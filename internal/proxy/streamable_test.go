package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
)

func TestProxy_StreamableHTTP_TaintwallAndSPIFFE(t *testing.T) {
	var gotPath, gotAgentID, gotSessionID, gotTraceparent string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAgentID = r.Header.Get("X-Agent-ID")
		gotSessionID = r.Header.Get("X-Session-ID")
		gotTraceparent = r.Header.Get("traceparent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","result":{"msg":"key sk-1234567890abcdef"},"id":1}`))
	}))
	defer upstream.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}

	cfg := &config.Config{
		Auth: config.AuthConfig{
			RequireAuth: true,
			MCPOAuth: config.MCPOAuthConfig{
				Enabled:              true,
				ResourceURL:          "https://mcp.corp.internal",
				AuthorizationServers: []string{"https://idp.corp.internal"},
			},
		},
		Upstreams: []config.UpstreamConfig{
			{
				ID:        "gh",
				BaseURL:   upstream.URL + "/mcp",
				Transport: config.TransportStreamableHTTP,
				AuthType:  config.AuthTypeNone,
			},
		},
	}

	pol := &policy.LocalPolicy{
		Roles: map[string]policy.Role{
			"admin":      {AllowTools: []string{"gh_listIssues"}},
			"prod-agent": {AllowTools: []string{"gh_listIssues"}},
		},
	}
	sc := scanner.NewTokenScannerFromRules("")
	p := NewProxy(cfg, pol, sc, nil)

	ks := auth.NewKeyStore("", nil)
	ks.AddStaticKey("tw-k1", pub)
	p.SetAuthenticator(auth.NewChain(
		auth.NewGwTokAuthenticator(ks, "taintwall", "veilgate"),
		auth.NewSPIFFEAuthenticator([]string{"corp.internal"}, "", nil, map[string][]string{
			"spiffe://corp.internal/ns/prod/*": {"prod-agent"},
		}),
	))

	t.Run("Unauthenticated returns 401 with RFC 9728 WWW-Authenticate", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"ping","id":1}`))
		w := httptest.NewRecorder()
		p.HandleStreamableHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
		if !strings.Contains(w.Header().Get("WWW-Authenticate"), "resource_metadata=") {
			t.Fatalf("missing resource_metadata challenge: %q", w.Header().Get("WWW-Authenticate"))
		}
	})

	t.Run("MCP initialize + Taintwall gw_tok tools/call + header propagation + DLP", func(t *testing.T) {
		tok1, _ := auth.MintEd25519GwTok("tw-k1", priv, map[string]any{
			"sub":   "agent-1",
			"sid":   "sess_abcdef12",
			"jti":   "jti-init-1",
			"iss":   "taintwall",
			"aud":   "veilgate",
			"exp":   time.Now().Add(2 * time.Minute).Unix(),
			"roles": []string{"admin"},
		})

		// 1. Initialize handshake
		rInit := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"initialize","id":0}`))
		rInit.Header.Set("Authorization", "Bearer "+tok1)
		wInit := httptest.NewRecorder()
		p.HandleStreamableHTTP(wInit, rInit)
		if wInit.Code != http.StatusOK {
			t.Fatalf("initialize expected 200, got %d: %s", wInit.Code, wInit.Body.String())
		}
		sid := wInit.Header().Get("Mcp-Session-Id")
		if sid == "" {
			t.Fatal("expected Mcp-Session-Id header on initialize")
		}

		// 2. tools/call over Streamable HTTP with Taintwall correlation headers
		tok2, _ := auth.MintEd25519GwTok("tw-k1", priv, map[string]any{
			"sub":   "agent-1",
			"sid":   "sess_abcdef12",
			"jti":   "jti-call-2",
			"iss":   "taintwall",
			"aud":   "veilgate",
			"exp":   time.Now().Add(2 * time.Minute).Unix(),
			"roles": []string{"admin"},
		})
		rCall := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"gh_listIssues"},"id":1}`))
		rCall.Header.Set("Authorization", "Bearer "+tok2)
		rCall.Header.Set("Mcp-Session-Id", sid)
		rCall.Header.Set("X-Agent-ID", "agent-1")
		rCall.Header.Set("X-Session-ID", "sess_abcdef12")
		rCall.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		wCall := httptest.NewRecorder()
		p.HandleStreamableHTTP(wCall, rCall)

		if wCall.Code != http.StatusOK {
			t.Fatalf("tools/call expected 200, got %d: %s", wCall.Code, wCall.Body.String())
		}
		if gotPath != "/mcp" {
			t.Fatalf("streamable-http upstream should hit /mcp directly (not /message), got %q", gotPath)
		}
		if gotAgentID != "agent-1" || gotSessionID != "sess_abcdef12" || !strings.HasPrefix(gotTraceparent, "00-4bf92f35") {
			t.Fatalf("Taintwall headers not propagated: agent=%q sid=%q trace=%q", gotAgentID, gotSessionID, gotTraceparent)
		}
		if strings.Contains(wCall.Body.String(), "sk-1234567890abcdef") || !strings.Contains(wCall.Body.String(), "[REDACTED]") {
			t.Fatalf("expected output DLP redaction, got: %s", wCall.Body.String())
		}
	})

	t.Run("SPIFFE X.509-SVID RBAC enforcement on Streamable HTTP", func(t *testing.T) {
		u, _ := url.Parse("spiffe://corp.internal/ns/prod/sa/worker")
		rDeny := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"gh_deleteRepo"},"id":2}`))
		rDeny.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{u}}}}
		wDeny := httptest.NewRecorder()
		p.HandleStreamableHTTP(wDeny, rDeny)

		var resp JSONRPCResp
		_ = json.Unmarshal(wDeny.Body.Bytes(), &resp)
		if resp.Error == nil || resp.Error.Code != -32001 {
			t.Fatalf("expected -32001 RBAC deny for SPIFFE workload, got: %s", wDeny.Body.String())
		}
	})
}
