package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
)

func TestExtractActChainAndOwnerSubject(t *testing.T) {
	claims := map[string]any{
		"sub": "subagent-sql",
		"act": map[string]any{
			"sub": "agent-finance",
			"act": map[string]any{
				"sub": "alice@corp.internal",
			},
		},
	}

	chain, err := extractActChain(claims)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"agent-finance", "alice@corp.internal"}
	if !reflect.DeepEqual(chain, want) {
		t.Fatalf("extractActChain = %v, want %v", chain, want)
	}
	if owner := resolveOwnerSubject("subagent-sql", chain); owner != "alice@corp.internal" {
		t.Fatalf("resolveOwnerSubject = %q, want alice@corp.internal", owner)
	}
}

func TestExtractActChain_FailClosedOnDepthAndDirtyNodes(t *testing.T) {
	// Depth-9 chain MUST fail closed (never truncate root owner).
	var deep map[string]any
	for i := 9; i >= 1; i-- {
		node := map[string]any{"sub": "actor"}
		if deep != nil {
			node["act"] = deep
		}
		deep = node
	}
	if _, err := extractActChain(map[string]any{"act": deep}); !errors.Is(err, ErrInvalidActClaim) {
		t.Fatalf("depth-9 act chain: got err=%v, want ErrInvalidActClaim", err)
	}

	// Control characters, oversized values, and non-string sub must all fail closed.
	cases := []map[string]any{
		{"act": map[string]any{"sub": "evil\r\nX-Injected: true"}},
		{"act": map[string]any{"sub": strings.Repeat("a", maxClaimValueLen+5)}},
		{"act": map[string]any{"sub": 12345}},
		{"act": "not-an-object"},
	}
	for i, tc := range cases {
		if _, err := extractActChain(tc); !errors.Is(err, ErrInvalidActClaim) {
			t.Fatalf("case %d: got err=%v, want ErrInvalidActClaim", i, err)
		}
	}
}

func TestJWTAndSigner_SessionPrecedenceAndActRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ks := NewKeyStore("", nil)
	ks.AddStaticKey("k1", pub)

	now := time.Now()
	rawGw, err := MintEd25519GwTok("k1", priv, map[string]any{
		"iss":        "https://idp.corp.internal",
		"aud":        "veilgate-mcp",
		"sub":        "agent-orchestrator",
		"session_id": "idp-sess-999",
		"psid":       "parent-sess-111",
		"act": map[string]any{
			"sub": "alice@corp.internal",
		},
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rawJWT := strings.TrimPrefix(rawGw, GwTokPrefix)

	jwtAuth := &JWTAuthenticator{
		Keys:     ks,
		Issuer:   "https://idp.corp.internal",
		Audience: "veilgate-mcp",
	}
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+rawJWT)
	req.Header.Set("X-Session-ID", "forged-client-session")

	p, err := jwtAuth.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("JWT auth failed: %v", err)
	}
	if p.SessionID != "idp-sess-999" {
		t.Fatalf("SessionID = %q, want idp-sess-999", p.SessionID)
	}
	if got := ResolveSessionID(p, req.Header.Get("X-Session-ID")); got != "idp-sess-999" {
		t.Fatalf("ResolveSessionID allowed spoofed header: got %q", got)
	}
	if p.OwnerSubject != "alice@corp.internal" {
		t.Fatalf("OwnerSubject = %q, want alice@corp.internal", p.OwnerSubject)
	}
	if !reflect.DeepEqual(p.ActChain, []string{"alice@corp.internal"}) {
		t.Fatalf("ActChain = %v, want [alice@corp.internal]", p.ActChain)
	}

	// Mint downstream gw_tok and verify with GwTokAuthenticator
	signer, err := NewIdentitySigner(config.IdentitySignerConfig{Enabled: true, KeyID: "vg-1", Issuer: "veilgate", TTLSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	// Verify signer derives owner_sub strictly from act chain (ignores spoofed p.OwnerSubject).
	p.OwnerSubject = "mallory@evil.com"
	outGw, err := signer.MintTaintwallGwTok(p, "taintwall", "")
	if err != nil {
		t.Fatal(err)
	}
	gwKS := NewKeyStore("", nil)
	gwKS.AddStaticKey("vg-1", signer.PublicKey())
	gwAuth := NewGwTokAuthenticator(gwKS, "veilgate", "taintwall")

	gwReq := httptest.NewRequest("POST", "/mcp", nil)
	gwReq.Header.Set("Authorization", "Bearer "+outGw)
	p2, err := gwAuth.Authenticate(context.Background(), gwReq)
	if err != nil {
		t.Fatalf("GwTok auth failed: %v", err)
	}
	if p2.OwnerSubject != "alice@corp.internal" || !reflect.DeepEqual(p2.ActChain, []string{"alice@corp.internal"}) {
		t.Fatalf("round-trip lineage mismatch: owner=%q chain=%v", p2.OwnerSubject, p2.ActChain)
	}
	if p2.SessionID != "idp-sess-999" || p2.ParentSessionID != "parent-sess-111" {
		t.Fatalf("round-trip session mismatch: sid=%q psid=%q", p2.SessionID, p2.ParentSessionID)
	}
}
