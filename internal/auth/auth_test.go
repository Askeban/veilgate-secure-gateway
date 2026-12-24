package auth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
)

func signRS256(t *testing.T, kid string, priv *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(jwtHeader{Alg: "RS256", Typ: "JWT", Kid: kid})
	pay, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	d := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signEdDSA(t *testing.T, kid string, priv ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: kid})
	pay, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sig := ed25519.Sign(priv, []byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestJWTAuthenticator_JWKSAndNestedRoles(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen RSA key: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc := jwksDocument{
			Keys: []jwkKey{{
				Kty: "RSA",
				Kid: "rsa-k1",
				Alg: "RS256",
				Use: "sig",
				N:   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
			}},
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer jwksSrv.Close()

	ks := NewKeyStore(jwksSrv.URL, jwksSrv.Client())
	authN := &JWTAuthenticator{
		Keys:       ks,
		Issuer:     "https://idp.corp.internal",
		Audience:   "https://mcp.corp.internal",
		RolesClaim: "realm_access.roles",
	}

	tok := signRS256(t, "rsa-k1", priv, map[string]any{
		"sub":          "alice@corp.internal",
		"iss":          "https://idp.corp.internal",
		"aud":          []string{"https://mcp.corp.internal"},
		"exp":          time.Now().Add(5 * time.Minute).Unix(),
		"scope":        "mcp:read mcp:write",
		"realm_access": map[string]any{"roles": []string{"platform-admin", "viewer"}},
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tok)

	p, err := authN.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("expected valid JWT, got err: %v", err)
	}
	if p.Subject != "alice@corp.internal" || p.AuthMethod != "jwt" {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if !p.HasRole("platform-admin") || !p.HasScope("mcp:write") {
		t.Fatalf("missing expected roles/scopes: %+v", p)
	}

	// Expired token must fail closed
	expiredTok := signRS256(t, "rsa-k1", priv, map[string]any{
		"sub": "alice",
		"iss": "https://idp.corp.internal",
		"aud": "https://mcp.corp.internal",
		"exp": time.Now().Add(-1 * time.Minute).Unix(),
	})
	reqExp := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqExp.Header.Set("Authorization", "Bearer "+expiredTok)
	if _, err := authN.Authenticate(context.Background(), reqExp); err == nil {
		t.Fatal("expected expired JWT to fail")
	}
}

func TestGwTokAuthenticator_TaintwallCompatAndReplayBlock(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	ks := NewKeyStore("", nil)
	ks.AddStaticKey("tw-k1", pub)

	authN := NewGwTokAuthenticator(ks, "taintwall", "veilgate")
	tok, err := MintEd25519GwTok("tw-k1", priv, map[string]any{
		"sub":    "agent-billing",
		"sid":    "sess_12345678",
		"psid":   "parent_87654321",
		"jti":    "jti-unique-001",
		"iss":    "taintwall",
		"aud":    "veilgate",
		"exp":    time.Now().Add(2 * time.Minute).Unix(),
		"roles":  []string{"admin"},
		"scopes": []string{"mcp:read"},
	})
	if err != nil {
		t.Fatalf("mint gwtok: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tok)

	p, err := authN.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("expected valid gw_tok, got: %v", err)
	}
	if p.AuthMethod != "gwtok" || p.Subject != "agent-billing" || p.SessionID != "sess_12345678" || !p.HasRole("admin") {
		t.Fatalf("unexpected gw_tok principal: %+v", p)
	}

	// Replay with same JTI MUST fail closed
	if _, err := authN.Authenticate(context.Background(), req); err != ErrGwTokReplayed {
		t.Fatalf("expected ErrGwTokReplayed on reuse, got: %v", err)
	}
}

func TestSPIFFEAuthenticator_X509AndJWTSVID(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	ks := NewKeyStore("", nil)
	ks.AddStaticKey("spire-k1", pub)

	spiffeAuth := NewSPIFFEAuthenticator(
		[]string{"corp.internal"},
		"https://mcp.corp.internal",
		ks,
		map[string][]string{
			"spiffe://corp.internal/ns/prod/*": {"prod-agent"},
		},
	)

	t.Run("X.509-SVID mTLS URI SAN", func(t *testing.T) {
		u, _ := url.Parse("spiffe://corp.internal/ns/prod/sa/planner")
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{u}}},
		}
		p, err := spiffeAuth.Authenticate(context.Background(), req)
		if err != nil {
			t.Fatalf("expected valid X.509-SVID, got: %v", err)
		}
		if p.AuthMethod != "spiffe_x509" || p.SPIFFEID != u.String() || !p.HasRole("prod-agent") {
			t.Fatalf("unexpected SPIFFE principal: %+v", p)
		}
	})

	t.Run("Untrusted SPIFFE Trust Domain fails closed", func(t *testing.T) {
		u, _ := url.Parse("spiffe://evil.example/ns/prod/sa/planner")
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{u}}},
		}
		if _, err := spiffeAuth.Authenticate(context.Background(), req); err != ErrUntrustedSPIFFEDomain {
			t.Fatalf("expected ErrUntrustedSPIFFEDomain, got: %v", err)
		}
	})

	t.Run("JWT-SVID Bearer token", func(t *testing.T) {
		jwtSVID := signEdDSA(t, "spire-k1", priv, map[string]any{
			"sub": "spiffe://corp.internal/ns/prod/sa/worker",
			"aud": []string{"https://mcp.corp.internal"},
			"exp": time.Now().Add(5 * time.Minute).Unix(),
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+jwtSVID)

		p, err := spiffeAuth.Authenticate(context.Background(), req)
		if err != nil {
			t.Fatalf("expected valid JWT-SVID, got: %v", err)
		}
		if p.AuthMethod != "spiffe_jwt" || p.TrustDomain != "corp.internal" || !p.HasRole("prod-agent") {
			t.Fatalf("unexpected JWT-SVID principal: %+v", p)
		}
	})
}

func TestOAuthPRMAndChallenge(t *testing.T) {
	cfg := config.MCPOAuthConfig{
		Enabled:              true,
		ResourceURL:          "https://mcp.corp.internal",
		AuthorizationServers: []string{"https://idp.corp.internal"},
		ScopesSupported:      []string{"mcp:read", "mcp:write"},
	}
	w := httptest.NewRecorder()
	NewPRMHandler(cfg).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var meta ProtectedResourceMetadata
	if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil {
		t.Fatalf("unmarshal PRM: %v", err)
	}
	if meta.Resource != "https://mcp.corp.internal" || len(meta.AuthorizationServers) != 1 {
		t.Fatalf("unexpected PRM: %+v", meta)
	}

	w401 := httptest.NewRecorder()
	WriteUnauthorizedChallenge(w401, cfg, "Unauthorized")
	if w401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w401.Code)
	}
	hdr := w401.Header().Get("WWW-Authenticate")
	if !strings.Contains(hdr, `resource_metadata="https://mcp.corp.internal/.well-known/oauth-protected-resource"`) {
		t.Fatalf("unexpected WWW-Authenticate header: %q", hdr)
	}
}
