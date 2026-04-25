package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// stubTechnitium returns a server that records which endpoints were hit.
func stubTechnitium(t *testing.T) (*httptest.Server, *atomic.Int32, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var addCount, deleteCount, zoneLookupCount atomic.Int32
	mux := http.NewServeMux()
	okResp := []byte(`{"status":"ok"}`)
	mux.HandleFunc("/api/zones/records/get", func(w http.ResponseWriter, r *http.Request) {
		zoneLookupCount.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":   "ok",
			"response": map[string]any{"zone": map[string]any{"name": "k8s.seekthelight.ca"}},
		})
	})
	mux.HandleFunc("/api/zones/records/add", func(w http.ResponseWriter, r *http.Request) {
		addCount.Add(1)
		_, _ = w.Write(okResp)
	})
	mux.HandleFunc("/api/zones/records/delete", func(w http.ResponseWriter, r *http.Request) {
		deleteCount.Add(1)
		_, _ = w.Write(okResp)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &addCount, &deleteCount, &zoneLookupCount
}

func newChallenge(serverURL string, relyOnTTL bool) *v1alpha1.ChallengeRequest {
	cfgRaw := url.Values{}
	_ = cfgRaw
	cfg := technitiumDNSProviderConfig{
		ServerURL: serverURL,
		Zone:      "k8s.seekthelight.ca",
		TTL:       60,
		RelyOnTTL: relyOnTTL,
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
	c := &technitiumDNSProviderSolver{
		client:           fake.NewSimpleClientset(tokSecret),
		connectorCreator: newTechnitiumConnector,
	}
	return c
}

func TestCleanUp_RelyOnTTL_SkipsDelete(t *testing.T) {
	srv, addCount, deleteCount, _ := stubTechnitium(t)
	solver := newSolverWithFakeClient(t)

	if err := solver.Present(newChallenge(srv.URL, true)); err != nil {
		t.Fatalf("Present returned error: %v", err)
	}
	if got := addCount.Load(); got != 1 {
		t.Fatalf("Present should have called add once, got %d", got)
	}

	if err := solver.CleanUp(newChallenge(srv.URL, true)); err != nil {
		t.Fatalf("CleanUp returned error with relyOnTtl=true: %v", err)
	}
	if got := deleteCount.Load(); got != 0 {
		t.Fatalf("CleanUp must NOT call delete when relyOnTtl=true; got %d delete calls", got)
	}
}

func TestCleanUp_DefaultBehavior_CallsDelete(t *testing.T) {
	srv, _, deleteCount, _ := stubTechnitium(t)
	solver := newSolverWithFakeClient(t)

	if err := solver.CleanUp(newChallenge(srv.URL, false)); err != nil {
		t.Fatalf("CleanUp returned error: %v", err)
	}
	if got := deleteCount.Load(); got != 1 {
		t.Fatalf("CleanUp should call delete exactly once when relyOnTtl=false; got %d", got)
	}
	if !strings.HasPrefix(srv.URL, "http://") {
		t.Fatalf("test server URL unexpectedly schemed: %s", srv.URL)
	}
}
