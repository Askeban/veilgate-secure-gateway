package policy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOPAPolicy_ObjectResult(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"allow":true,"role":"admin"}}`))
	}))
	defer srv.Close()

	pol := NewOPAPolicy(srv.URL)
	if role := pol.GetRole("sk-1"); role != "admin" {
		t.Fatalf("expected role admin, got %q", role)
	}
	if !pol.AllowTool("admin", "fs_read") {
		t.Fatal("expected AllowTool true")
	}
}

func TestOPAPolicy_BoolResult(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":true}`))
	}))
	defer srv.Close()

	pol := NewOPAPolicy(srv.URL)
	if !pol.AllowTool("admin", "fs_read") {
		t.Fatal("expected AllowTool true for boolean OPA result")
	}
}

func TestOPAPolicy_FailClosedOnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	pol := NewOPAPolicy(srv.URL)
	if pol.AllowTool("admin", "fs_read") {
		t.Fatal("expected fail-closed false on OPA 500")
	}
}
