package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/audit"
	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
	"github.com/Askeban/veilgate-secure-gateway/internal/security"
	"github.com/Askeban/veilgate-secure-gateway/internal/telemetry"
)

func signTestEdDSA(t *testing.T, kid string, priv ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	gwTok, err := auth.MintEd25519GwTok(kid, priv, claims)
	if err != nil {
		t.Fatalf("sign EdDSA: %v", err)
	}
	return strings.TrimPrefix(gwTok, auth.GwTokPrefix)
}

func TestEnterpriseE2E_FullWorkflows(t *testing.T) {
	// 1. Live Mock OIDC / JWKS Server
	idpPub, idpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen idp key: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "idp-k1",
				"x":   base64.RawURLEncoding.EncodeToString(idpPub),
			}},
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer jwksSrv.Close()

	// 2. Live Mock OAuth RFC 8693 Token Exchange Server
	var exchangeCount int
	var exMu sync.Mutex
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		if r.FormValue("subject_token") == "" {
			http.Error(w, "missing subject_token", http.StatusBadRequest)
			return
		}
		exMu.Lock()
		exchangeCount++
		exMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"exchanged-downstream-tok-999","token_type":"Bearer","expires_in":300}`))
	}))
	defer oauthSrv.Close()

	// 3. Live Mock OTLP Trace Collector
	var otlpMu sync.Mutex
	var receivedSpans int
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "mcp.tools/call") {
			otlpMu.Lock()
			receivedSpans++
			otlpMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	// 4. Live Mock Streamable HTTP MCP Upstream (also verifies exchanged token + signed identity JWT)
	var upMu sync.Mutex
	var lastAuthHeader, lastIdentityHeader string
	mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		lastAuthHeader = r.Header.Get("Authorization")
		lastIdentityHeader = r.Header.Get("X-Veilgate-Identity")
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","result":{"pods":["app-1"]},"id":1}`))
	}))
	defer mcpUpstream.Close()

	// 5. Live Mock Taintwall Downstream (verifies Veilgate-minted gw_tok.<jwt>)
	signer, err := auth.NewIdentitySigner(config.IdentitySignerConfig{
		Enabled: true,
		KeyID:   "vg-k1",
		Issuer:  "veilgate",
	})
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	taintwallKS := auth.NewKeyStore("", nil)
	taintwallKS.AddStaticKey("vg-k1", signer.PublicKey())
	taintwallVerifier := auth.NewGwTokAuthenticator(taintwallKS, "veilgate", "taintwall")

	var twPrincipal *auth.Principal
	taintwallDownstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := taintwallVerifier.Authenticate(r.Context(), r)
		if err != nil {
			http.Error(w, "taintwall rejected gw_tok: "+err.Error(), http.StatusUnauthorized)
			return
		}
		twPrincipal = p
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","result":{"ok":true},"id":2}`))
	}))
	defer taintwallDownstream.Close()

	// 6. Initialize Hash-Chained Audit Log
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit.InitAuditFileWithChain(auditPath, true)
	defer audit.CloseAuditFile()

	// 7. Wire Proxy with CEL + Tool Pinner + OIDC JWKS + Token Exchange + Identity Signer + OTLP
	celEng, err := policy.NewCELEngineFromFile("../../policies.example.yaml")
	if err != nil {
		t.Fatalf("load CEL policies: %v", err)
	}

	k8sHash, _ := security.ComputeToolHash("k8s_getPods", "List pods", json.RawMessage(`{"type":"object"}`))
	ghHash, _ := security.ComputeToolHash("github_listRepos", "List repos", json.RawMessage(`{"type":"object"}`))
	pinner, err := security.NewToolPinner("enforce", "", map[string]string{
		"k8s_getPods":      k8sHash,
		"github_listRepos": ghHash,
	})
	if err != nil {
		t.Fatalf("new pinner: %v", err)
	}

	cfg := &config.Config{
		Auth: config.AuthConfig{
			RequireAuth: true,
			JWT: config.JWTAuthConfig{
				Enabled:    true,
				JWKSURL:    jwksSrv.URL,
				Issuer:     "https://idp.corp.internal",
				Audience:   "https://mcp.corp.internal",
				RolesClaim: "realm_access.roles",
			},
		},
		Upstreams: []config.UpstreamConfig{
			{
				ID:        "k8s",
				BaseURL:   mcpUpstream.URL,
				Transport: config.TransportStreamableHTTP,
				AuthType:  config.AuthTypeTokenExchange,
				Auth: map[string]any{
					"token_url":     oauthSrv.URL,
					"client_id":     "veilgate-gw",
					"client_secret": "s3cr3t",
					"audience":      "k8s-mcp",
					"scope":         "k8s:read",
				},
				IdentityForwarding: config.IdentityForwardingConfig{
					Mode:     "signed_jwt",
					Header:   "X-Veilgate-Identity",
					Audience: "k8s-mcp",
				},
			},
			{
				ID:        "github",
				BaseURL:   taintwallDownstream.URL,
				Transport: config.TransportStreamableHTTP,
				AuthType:  config.AuthTypeNone,
				IdentityForwarding: config.IdentityForwardingConfig{
					Mode:     "taintwall_gwtok",
					Header:   "Authorization",
					Audience: "taintwall",
				},
			},
		},
	}

	authChain, err := auth.BuildChain(cfg.Auth, celEng)
	if err != nil {
		t.Fatalf("build auth chain: %v", err)
	}
	exporter := telemetry.NewExporter(otlpSrv.URL, "veilgate-test")

	p := NewProxy(cfg, celEng, scanner.NewTokenScannerFromRules(""), nil)
	p.SetAuthenticator(authChain)
	p.SetIdentitySigner(signer)
	p.SetToolPinner(pinner)
	p.SetTracer(exporter)

	userJWT := signTestEdDSA(t, "idp-k1", idpPriv, map[string]any{
		"sub":          "sauransh@corp.internal",
		"iss":          "https://idp.corp.internal",
		"aud":          "https://mcp.corp.internal",
		"exp":          time.Now().Add(5 * time.Minute).Unix(),
		"realm_access": map[string]any{"roles": []string{"platform-admin"}},
	})

	// Workflow A: OIDC JWT -> CEL allow -> Tool Pin pass -> RFC 8693 Token Exchange + Signed Identity JWT -> OTLP
	t.Run("Workflow A: OIDC + CEL + Token Exchange + Signed Identity + OTLP", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"k8s_getPods","arguments":{"namespace":"payments"}},"id":1}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+userJWT)
		req.Header.Set("X-Session-ID", "sess_e2e_123456")
		req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		w := httptest.NewRecorder()
		p.HandleStreamableHTTP(w, req)

		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "app-1") {
			t.Fatalf("expected 200 with pods, got %d: %s", w.Code, w.Body.String())
		}
		upMu.Lock()
		authHdr, idHdr := lastAuthHeader, lastIdentityHeader
		upMu.Unlock()
		if authHdr != "Bearer exchanged-downstream-tok-999" {
			t.Fatalf("expected RFC 8693 exchanged token, got %q", authHdr)
		}
		if len(strings.Split(idHdr, ".")) != 3 {
			t.Fatalf("expected signed Ed25519 JWT in X-Veilgate-Identity, got %q", idHdr)
		}
		exMu.Lock()
		ec := exchangeCount
		exMu.Unlock()
		if ec != 1 {
			t.Fatalf("expected 1 token exchange call, got %d", ec)
		}
	})

	// Workflow B: CEL explicit deny (kube-system) + Unpinned tool block
	t.Run("Workflow B: CEL kube-system deny & unpinned rug-pull block", func(t *testing.T) {
		// Unpinned tool must be blocked with -32006
		bodyUnpinned := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"k8s_deletePod","arguments":{"namespace":"kube-system"}},"id":2}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(bodyUnpinned))
		req.Header.Set("Authorization", "Bearer "+userJWT)
		w := httptest.NewRecorder()
		p.HandleStreamableHTTP(w, req)

		var resp JSONRPCResp
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if resp.Error == nil || resp.Error.Code != -32006 {
			t.Fatalf("expected -32006 unpinned tool block, got: %s", w.Body.String())
		}

		// Pinned k8s_getPods with kube-system arg must be blocked by CEL (-32001)
		bodyDeny := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"k8s_getPods","arguments":{"namespace":"kube-system"}},"id":3}`
		req2 := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(bodyDeny))
		req2.Header.Set("Authorization", "Bearer "+userJWT)
		w2 := httptest.NewRecorder()
		p.HandleStreamableHTTP(w2, req2)

		var resp2 JSONRPCResp
		_ = json.Unmarshal(w2.Body.Bytes(), &resp2)
		if resp2.Error == nil || resp2.Error.Code != -32001 {
			t.Fatalf("expected -32001 CEL deny for kube-system, got: %s", w2.Body.String())
		}
	})

	// Workflow C: Veilgate -> Taintwall Chaining (OIDC user -> Veilgate mints gw_tok -> Taintwall verifies)
	t.Run("Workflow C: Veilgate mints Taintwall-compatible gw_tok", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"github_listRepos"},"id":2}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+userJWT)
		req.Header.Set("X-Session-ID", "sess_chain_99999")
		w := httptest.NewRecorder()
		p.HandleStreamableHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 from Taintwall downstream, got %d: %s", w.Code, w.Body.String())
		}
		if twPrincipal == nil || twPrincipal.Subject != "sauransh@corp.internal" || !twPrincipal.HasRole("platform-admin") || twPrincipal.SessionID != "sess_chain_99999" {
			t.Fatalf("Taintwall downstream received unexpected principal: %+v", twPrincipal)
		}
	})

	// Workflow D: Role Resolution Bridge (/internal/auth/resolve)
	t.Run("Workflow D: Role Resolution Bridge for Taintwall", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/internal/auth/resolve", nil)
		req.Header.Set("Authorization", "Bearer "+userJWT)
		w := httptest.NewRecorder()
		auth.NewRoleResolveHandler(authChain).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		var rr auth.RoleResolveResponse
		_ = json.Unmarshal(w.Body.Bytes(), &rr)
		if !rr.Authenticated || rr.AgentProfile != "platform-admin" || rr.Subject != "sauransh@corp.internal" {
			t.Fatalf("unexpected role resolve response: %+v", rr)
		}
	})

	// Workflow E: Real-Time RBAC/MCP Event Stream for Taintwall DAG construction
	t.Run("Workflow E: Real-time EventBus emits RBAC tool call events for Taintwall DAG", func(t *testing.T) {
		ch, unsub := p.EventBus().Subscribe()
		defer unsub()

		body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"k8s_getPods","arguments":{"namespace":"payments"}},"id":9}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+userJWT)
		req.Header.Set("X-Session-ID", "sess_dag_stream_1")
		req.Header.Set("X-Agent-ID", "planner-agent")
		w := httptest.NewRecorder()
		p.HandleStreamableHTTP(w, req)

		select {
		case raw := <-ch:
			var ev telemetry.ToolCallEvent
			if err := json.Unmarshal(raw, &ev); err != nil {
				t.Fatalf("unmarshal event: %v", err)
			}
			if ev.Tool != "k8s_getPods" || ev.PolicyDecision != "allow" || ev.PolicyRuleID != "platform-admin-allow" || ev.SessionID != "sess_dag_stream_1" || ev.AgentID != "planner-agent" {
				t.Fatalf("unexpected DAG stream event: %+v", ev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for real-time DAG event")
		}
	})

	// Flush OTLP spans and verify delivery
	exporter.Close()
	otlpMu.Lock()
	spans := receivedSpans
	otlpMu.Unlock()
	if spans < 3 {
		t.Fatalf("expected >=3 OTLP spans exported, got %d", spans)
	}

	// Verify SHA-256 Hash-Chained Audit Log integrity & tamper detection
	audit.CloseAuditFile()
	count, err := audit.VerifyAuditChain(auditPath)
	if err != nil || count < 4 {
		t.Fatalf("expected valid audit chain (>=4 records), got count=%d err=%v", count, err)
	}

	// Tamper with audit file and confirm verifier catches it
	rawAudit, _ := os.ReadFile(auditPath)
	tampered := strings.Replace(string(rawAudit), "sauransh@corp.internal", "attacker@evil.com", 1)
	_ = os.WriteFile(auditPath, []byte(tampered), 0644)
	if _, err := audit.VerifyAuditChain(auditPath); err == nil {
		t.Fatal("expected VerifyAuditChain to detect tampered record")
	}
}
