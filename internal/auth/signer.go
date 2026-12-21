package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"

	"github.com/google/uuid"
)

// IdentitySigner mints short-lived Ed25519 identity assertion JWTs and
// Taintwall-compatible Mode B `gw_tok.<jwt>` tokens for downstream hops.
type IdentitySigner struct {
	keyID  string
	issuer string
	ttl    time.Duration
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
}

func NewIdentitySigner(cfg config.IdentitySignerConfig) (*IdentitySigner, error) {
	kid := strings.TrimSpace(cfg.KeyID)
	if kid == "" {
		kid = "veilgate-ed25519-1"
	}
	iss := strings.TrimSpace(cfg.Issuer)
	if iss == "" {
		iss = "veilgate"
	}
	ttl := time.Duration(cfg.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
	}

	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey

	rawKey := strings.TrimSpace(cfg.PrivateKeyPEM)
	if strings.HasPrefix(rawKey, "env://") {
		rawKey = strings.TrimSpace(os.Getenv(strings.TrimPrefix(rawKey, "env://")))
	} else if strings.HasPrefix(rawKey, "file://") {
		b, err := os.ReadFile(strings.TrimPrefix(rawKey, "file://"))
		if err != nil {
			return nil, fmt.Errorf("read identity signer private key: %w", err)
		}
		rawKey = strings.TrimSpace(string(b))
	}

	if rawKey == "" {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral Ed25519 signer key: %w", err)
		}
	} else {
		blk, _ := pem.Decode([]byte(rawKey))
		if blk == nil {
			return nil, errors.New("invalid PEM private key for identity signer")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
		}
		edPriv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("identity signer requires Ed25519 key, got %T", parsed)
		}
		priv = edPriv
		pub = edPriv.Public().(ed25519.PublicKey)
	}

	return &IdentitySigner{
		keyID:  kid,
		issuer: iss,
		ttl:    ttl,
		priv:   priv,
		pub:    pub,
	}, nil
}

func (s *IdentitySigner) KeyID() string               { return s.keyID }
func (s *IdentitySigner) PublicKey() ed25519.PublicKey { return s.pub }

// PublicKeyBase64 returns the raw 32-byte Ed25519 public key in standard base64
// (directly usable in Taintwall's `auth.ed25519_public_keys` config!).
func (s *IdentitySigner) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.pub)
}

func (s *IdentitySigner) buildClaims(p *Principal, audience, sessionID string) map[string]any {
	now := time.Now()
	sub := "anonymous"
	var roles, scopes, actChain []string
	var spiffeID, psid string
	if p != nil {
		if p.Subject != "" {
			sub = p.Subject
		}
		roles = p.Roles
		scopes = p.Scopes
		spiffeID = p.SPIFFEID
		psid = sanitizeLineageToken(p.ParentSessionID)
		actChain = p.ActChain
		if sessionID == "" {
			sessionID = p.SessionID
		}
	}
	if sessionID == "" {
		sessionID = "sess_" + strings.ReplaceAll(uuid.New().String(), "-", "")[:16]
	}

	ownerSub := resolveOwnerSubject(sub, actChain)

	claims := map[string]any{
		"sub": sub,
		"sid": sessionID,
		"jti": uuid.New().String(),
		"iss": s.issuer,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(s.ttl).Unix(),
	}
	if audience != "" {
		claims["aud"] = audience
	}
	if psid != "" {
		claims["psid"] = psid
	}
	if spiffeID != "" {
		claims["spiffe_id"] = spiffeID
	}
	if ownerSub != "" {
		claims["owner_sub"] = ownerSub
	}
	if act, err := buildActClaim(actChain); err == nil && act != nil {
		claims["act"] = act
	}
	if len(roles) > 0 {
		claims["roles"] = roles
	}
	if len(scopes) > 0 {
		claims["scopes"] = scopes
	}
	return claims
}

// MintIdentityJWT signs a compact EdDSA JWT assertion for downstream MCP servers.
func (s *IdentitySigner) MintIdentityJWT(p *Principal, audience, sessionID string) (string, error) {
	claims := s.buildClaims(p, audience, sessionID)
	gwTok, err := MintEd25519GwTok(s.keyID, s.priv, claims)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(gwTok, GwTokPrefix), nil
}

// MintTaintwallGwTok signs a Taintwall Mode B `gw_tok.<jwt>` token directly verifiable by Taintwall.
func (s *IdentitySigner) MintTaintwallGwTok(p *Principal, audience, sessionID string) (string, error) {
	claims := s.buildClaims(p, audience, sessionID)
	return MintEd25519GwTok(s.keyID, s.priv, claims)
}

// RoleResolveResponse is returned by POST /internal/auth/resolve for Taintwall / sidecar role bridging.
type RoleResolveResponse struct {
	Authenticated bool     `json:"authenticated"`
	Subject       string   `json:"subject,omitempty"`
	AuthMethod    string   `json:"auth_method,omitempty"`
	SPIFFEID      string   `json:"spiffe_id,omitempty"`
	Roles         []string `json:"roles,omitempty"`
	Scopes        []string `json:"scopes,omitempty"`
	AgentProfile  string   `json:"agent_profile,omitempty"`
}

// NewRoleResolveHandler exposes POST /internal/auth/resolve so Taintwall or sidecars
// can resolve an inbound credential into roles/scopes/profile without duplicating IdP config.
func NewRoleResolveHandler(chain Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p, err := chain.Authenticate(r.Context(), r)
		w.Header().Set("Content-Type", "application/json")
		if err != nil || p == nil {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(RoleResolveResponse{Authenticated: false})
			return
		}
		resp := RoleResolveResponse{
			Authenticated: true,
			Subject:       p.Subject,
			AuthMethod:    p.AuthMethod,
			SPIFFEID:      p.SPIFFEID,
			Roles:         p.Roles,
			Scopes:        p.Scopes,
			AgentProfile:  p.PrimaryRole(),
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	}
}
