package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

type technitiumStub struct {
	server          *httptest.Server
	addCount        atomic.Int32
	deleteCount     atomic.Int32
	zoneLookupCount atomic.Int32

	mu          sync.Mutex
	lastAddForm url.Values
}

func (s *technitiumStub) lastAdd() url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAddForm
}

func newTechnitiumStub(t *testing.T) *technitiumStub {
	t.Helper()
	s := &technitiumStub{}
	mux := http.NewServeMux()
	okResp := []byte(`{"status":"ok"}`)
	mux.HandleFunc("/api/zones/records/get", func(w http.ResponseWriter, r *http.Request) {
		s.zoneLookupCount.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":   "ok",
			"response": map[string]any{"zone": map[string]any{"name": "k8s.seekthelight.ca"}},
		})
	})
	mux.HandleFunc("/api/zones/records/add", func(w http.ResponseWriter, r *http.Request) {
		s.addCount.Add(1)
		_ = r.ParseForm()
		s.mu.Lock()
		s.lastAddForm = r.PostForm
		s.mu.Unlock()
		_, _ = w.Write(okResp)
	})
	mux.HandleFunc("/api/zones/records/delete", func(w http.ResponseWriter, r *http.Request) {
		s.deleteCount.Add(1)
		_, _ = w.Write(okResp)
	})
	s.server = httptest.NewServer(mux)
	t.Cleanup(s.server.Close)
	return s
}

func newChallenge(serverURL string, expiryTTL int) *v1alpha1.ChallengeRequest {
	cfg := technitiumDNSProviderConfig{
		ServerURL: serverURL,
		Zone:      "k8s.seekthelight.ca",
		TTL:       60,
		ExpiryTTL: expiryTTL,
		AuthTokenSecretRef: cmmeta.SecretKeySelector{
			LocalObjectReference: cmmeta.LocalObjectReference{Name: "tok"},
			Key:                  "token",
		},
	}
	raw, _ := json.Marshal(cfg)
	return &v1alpha1.ChallengeRequest{
		ResolvedFQDN:      "_acme-challenge.k8s.seekthelight.ca.",
		ResolvedZone:      "k8s.seekthelight.ca",
		Key:               "test-key",
		ResourceNamespace: "cert-manager",
		Config:            &v1.JSON{Raw: raw},
	}
}

func newSolverWithFakeClient(t *testing.T) *technitiumDNSProviderSolver {
	t.Helper()
	tokSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "tok", Namespace: "cert-manager"},
		Data:       map[string][]byte{"token": []byte("fake-token")},
	}
	return &technitiumDNSProviderSolver{
		client:           fake.NewSimpleClientset(tokSecret),
		connectorCreator: newTechnitiumConnector,
	}
}

func TestPresent_ExpiryTTLOmitted_NoExpiryParam(t *testing.T) {
	stub := newTechnitiumStub(t)
	solver := newSolverWithFakeClient(t)

	if err := solver.Present(newChallenge(stub.server.URL, 0)); err != nil {
		t.Fatalf("Present returned error: %v", err)
	}
	form := stub.lastAdd()
	if _, ok := form["expiryTtl"]; ok {
		t.Fatalf("add request must NOT include expiryTtl when ExpiryTTL=0; got %q", form.Get("expiryTtl"))
	}
}

func TestCleanUp_ExpiryTTLZero_CallsDelete(t *testing.T) {
	stub := newTechnitiumStub(t)
	solver := newSolverWithFakeClient(t)

	if err := solver.CleanUp(newChallenge(stub.server.URL, 0)); err != nil {
		t.Fatalf("CleanUp returned error: %v", err)
	}
	if got := stub.deleteCount.Load(); got != 1 {
		t.Fatalf("CleanUp should call delete exactly once when expiryTtl=0; got %d", got)
	}
}

func TestCleanUp_ExpiryTTLSet_SkipsDelete(t *testing.T) {
	stub := newTechnitiumStub(t)
	solver := newSolverWithFakeClient(t)

	if err := solver.Present(newChallenge(stub.server.URL, 60)); err != nil {
		t.Fatalf("Present returned error: %v", err)
	}
	if got := stub.addCount.Load(); got != 1 {
		t.Fatalf("Present should have called add once, got %d", got)
	}
	if got := stub.lastAdd().Get("expiryTtl"); got != "60" {
		t.Fatalf("add request must include expiryTtl=60; got %q", got)
	}

	if err := solver.CleanUp(newChallenge(stub.server.URL, 60)); err != nil {
		t.Fatalf("CleanUp returned error with expiryTtl=60: %v", err)
	}
	if got := stub.deleteCount.Load(); got != 0 {
		t.Fatalf("CleanUp must NOT call delete when expiryTtl > 0; got %d delete calls", got)
	}
}
