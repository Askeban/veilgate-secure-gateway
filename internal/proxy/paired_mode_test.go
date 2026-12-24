package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
)

func TestPairedMode_AnnotatePreservesRawSecretAndSetsXDLPHeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Upstream tries to spoof X-DLP-Hits; Veilgate must strip it and emit its own.
		w.Header().Set("X-DLP-Hits", "spoofed_upstream_hit")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": "secret=sk-1234567890abcdef"},
				},
			},
		})
	}))
	defer upstream.Close()

	// 1. Standalone mode (default redact) must rewrite secret to [REDACTED]
	standaloneCfg := &config.Config{
		Server: config.ServerConfig{
			StreamableHTTPEnabled: true,
			PairedMode:            false,
		},
		Upstreams: []config.UpstreamConfig{
			{ID: "vault", BaseURL: upstream.URL, Transport: config.TransportStreamableHTTP},
		},
	}
	pol := &policy.LocalPolicy{
		Bindings: map[string]map[string]string{
			"api_keys": {"test-key": "admin"},
		},
		Roles: map[string]policy.Role{
			"admin": {AllowTools: []string{"vault_readSecret"}},
		},
	}
	pStandalone := NewProxy(standaloneCfg, pol, scanner.NewTokenScanner(), nil)

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_readSecret","arguments":{}}}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-API-Key", "test-key")
	pStandalone.HandleStreamableHTTP(rec1, req1)

	if rec1.Code != http.StatusOK {
		t.Fatalf("standalone status = %d", rec1.Code)
	}
	if strings.Contains(rec1.Body.String(), "sk-1234567890abcdef") || !strings.Contains(rec1.Body.String(), "[REDACTED]") {
		t.Fatalf("standalone mode must redact secret, got: %s", rec1.Body.String())
	}
	if rec1.Header().Get("X-DLP-Hits") != "" {
		t.Fatalf("standalone mode must not leak X-DLP-Hits, got %q", rec1.Header().Get("X-DLP-Hits"))
	}

	// 2. Paired mode (annotate) must preserve raw bytes for Taintwall «sec:...» virtualization + emit X-DLP-Hits
	pairedCfg := &config.Config{
		Server: config.ServerConfig{
			StreamableHTTPEnabled: true,
			PairedMode:            true,
		},
		Upstreams: []config.UpstreamConfig{
			{ID: "vault", BaseURL: upstream.URL, Transport: config.TransportStreamableHTTP},
		},
	}
	pPaired := NewProxy(pairedCfg, pol, scanner.NewTokenScanner(), nil)

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_readSecret","arguments":{}}}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-API-Key", "test-key")
	pPaired.HandleStreamableHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("paired status = %d", rec2.Code)
	}
	if !strings.Contains(rec2.Body.String(), "sk-1234567890abcdef") {
		t.Fatalf("paired_mode must preserve raw secret bytes for Taintwall virtualization, got: %s", rec2.Body.String())
	}
	if gotHits := rec2.Header().Get("X-DLP-Hits"); gotHits != "dlp_pattern_0" {
		t.Fatalf("paired_mode X-DLP-Hits = %q, want dlp_pattern_0", gotHits)
	}

	// 3. HandleRequest (/mcp/{id}) must strip upstream spoofed X-DLP-* headers and update Content-Length
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/mcp/vault", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"vault_readSecret","params":{}}`))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("X-API-Key", "test-key")
	pStandalone.HandleRequest(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("HandleRequest standalone status = %d", rec3.Code)
	}
	if rec3.Header().Get("X-DLP-Hits") != "" {
		t.Fatalf("HandleRequest standalone leaked upstream X-DLP-Hits: %q", rec3.Header().Get("X-DLP-Hits"))
	}
	if !strings.Contains(rec3.Body.String(), "[REDACTED]") || strings.Contains(rec3.Body.String(), "sk-1234567890abcdef") {
		t.Fatalf("HandleRequest standalone must redact secret, got: %s", rec3.Body.String())
	}

	// 4. HandleRequest paired_mode must emit ONLY Veilgate's X-DLP-Hits (never upstream spoofed_upstream_hit)
	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodPost, "/mcp/vault", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"vault_readSecret","params":{}}`))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("X-API-Key", "test-key")
	pPaired.HandleRequest(rec4, req4)
	if rec4.Header().Get("X-DLP-Hits") != "dlp_pattern_0" {
		t.Fatalf("HandleRequest paired X-DLP-Hits = %q, want dlp_pattern_0 (spoofed header leaked?)", rec4.Header().Get("X-DLP-Hits"))
	}

	// 5. Non-200 upstream error containing raw secret must NOT echo raw secret in standalone mode
	errUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("db fail: key=sk-9876543210abcdef"))
	}))
	defer errUpstream.Close()
	errCfg := &config.Config{
		Server: config.ServerConfig{PairedMode: false},
		Upstreams: []config.UpstreamConfig{
			{ID: "errsvc", BaseURL: errUpstream.URL, Transport: config.TransportStreamableHTTP},
		},
	}
	polErr := &policy.LocalPolicy{
		Bindings: map[string]map[string]string{"api_keys": {"test-key": "admin"}},
		Roles:    map[string]policy.Role{"admin": {AllowTools: []string{"errsvc_call"}}},
	}
	pErr := NewProxy(errCfg, polErr, scanner.NewTokenScanner(), nil)
	rec5 := httptest.NewRecorder()
	req5 := httptest.NewRequest(http.MethodPost, "/mcp/errsvc", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"errsvc_call","params":{}}`))
	req5.Header.Set("X-API-Key", "test-key")
	pErr.HandleRequest(rec5, req5)
	if strings.Contains(rec5.Body.String(), "sk-9876543210abcdef") {
		t.Fatalf("non-200 upstream error echoed raw secret: %s", rec5.Body.String())
	}

	// 6. Blocked JSON map key must still be rejected by ScanJSONArguments
	rec6 := httptest.NewRecorder()
	req6 := httptest.NewRequest(http.MethodPost, "/mcp/vault", strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"vault_readSecret","params":{"rm -rf /":true}}`))
	req6.Header.Set("X-API-Key", "test-key")
	pStandalone.HandleRequest(rec6, req6)
	if !strings.Contains(rec6.Body.String(), "-32003") {
		t.Fatalf("blocked JSON key was not rejected: %s", rec6.Body.String())
	}

	// 7. ReloadConfig with unreadable DLP rules file must retain existing active scanner
	before := pStandalone.getScanner()
	pStandalone.ReloadConfig(&config.Config{
		Server: config.ServerConfig{
			DLPRulesPath: "/nonexistent/path/dlp_rules.json",
		},
	})
	if pStandalone.getScanner() != before {
		t.Fatal("ReloadConfig replaced active scanner with fallback on unreadable rules file")
	}
}
