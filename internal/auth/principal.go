package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

var (
	// ErrNotApplicable indicates an authenticator does not handle this request's credential type.
	ErrNotApplicable = errors.New("auth method not applicable")
	// ErrUnauthenticated indicates credentials were missing or invalid.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrInvalidActClaim indicates a malformed or excessively nested RFC 8693 `act` claim.
	ErrInvalidActClaim = errors.New("INVALID_ACT_CLAIM")
)

// Principal represents a unified, verified caller identity across OIDC/JWT,
// SPIFFE/SPIRE (X.509-SVID & JWT-SVID), Taintwall Mode B gw_tok, mTLS, and API keys.
type Principal struct {
	Subject         string         `json:"subject"`
	AuthMethod      string         `json:"auth_method"` // "jwt", "spiffe_x509", "spiffe_jwt", "gwtok", "mtls", "api_key"
	Issuer          string         `json:"issuer,omitempty"`
	SPIFFEID        string         `json:"spiffe_id,omitempty"`
	TrustDomain     string         `json:"trust_domain,omitempty"`
	SessionID       string         `json:"session_id,omitempty"`
	ParentSessionID string         `json:"parent_session_id,omitempty"`
	TokenJTI        string         `json:"token_jti,omitempty"`
	OwnerSubject    string         `json:"owner_subject,omitempty"`
	ActChain        []string       `json:"act_chain,omitempty"`
	Roles           []string       `json:"roles,omitempty"`
	Scopes          []string       `json:"scopes,omitempty"`
	Claims          map[string]any `json:"claims,omitempty"`
	RawToken        string         `json:"-"`
	ExpiresAt       time.Time      `json:"expires_at,omitempty"`
}

const (
	maxActChainDepth = 8
	maxClaimValueLen = 256
)

func sanitizeLineageToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxClaimValueLen {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

// extractActChain parses nested RFC 8693 `act` delegation claims (e.g.
// {"sub": "agent-a", "act": {"sub": "alice@corp.internal"}}) into an ordered
// slice of verified actor subjects. Fails closed on depth > maxActChainDepth,
// non-map `act`, or malformed/control-char/oversized `sub`.
func extractActChain(claims map[string]any) ([]string, error) {
	if claims == nil {
		return nil, nil
	}
	rawAct, present := claims["act"]
	if !present || rawAct == nil {
		return nil, nil
	}
	cur, ok := rawAct.(map[string]any)
	if !ok {
		return nil, ErrInvalidActClaim
	}
	var chain []string
	for depth := 0; cur != nil; depth++ {
		if depth >= maxActChainDepth {
			return nil, ErrInvalidActClaim
		}
		subRaw, ok := cur["sub"].(string)
		if !ok {
			return nil, ErrInvalidActClaim
		}
		sub := sanitizeLineageToken(subRaw)
		if sub == "" {
			return nil, ErrInvalidActClaim
		}
		chain = append(chain, sub)
		nextRaw, hasNext := cur["act"]
		if !hasNext || nextRaw == nil {
			break
		}
		next, ok := nextRaw.(map[string]any)
		if !ok {
			return nil, ErrInvalidActClaim
		}
		cur = next
	}
	return chain, nil
}

// resolveOwnerSubject returns the root human/originating owner of a delegation chain.
// In RFC 8693, the subject of the innermost `act` claim is the outermost delegating actor,
// while when no `act` claim exists, the principal's own Subject is the owner.
func resolveOwnerSubject(sub string, actChain []string) string {
	if len(actChain) > 0 {
		return actChain[len(actChain)-1]
	}
	return sanitizeLineageToken(sub)
}

// extractSessionID pulls a sanitized session ID from verified JWT claims (`sid` > `session_id`).
func extractSessionID(claims map[string]any) string {
	if claims == nil {
		return ""
	}
	for _, key := range []string{"sid", "session_id"} {
		if s, ok := claims[key].(string); ok {
			if clean := sanitizeLineageToken(s); clean != "" {
				return clean
			}
		}
	}
	return ""
}

// ResolveSessionID enforces deterministic unspoofable precedence:
// verified token SessionID > X-Session-ID header.
func ResolveSessionID(p *Principal, headerVal string) string {
	if p != nil && strings.TrimSpace(p.SessionID) != "" {
		return sanitizeLineageToken(p.SessionID)
	}
	return sanitizeLineageToken(headerVal)
}

// buildActClaim converts an ordered ActChain slice back into a nested RFC 8693 `act` map.
// Fails closed if chain exceeds maxActChainDepth or contains invalid entries.
func buildActClaim(chain []string) (map[string]any, error) {
	if len(chain) == 0 {
		return nil, nil
	}
	if len(chain) > maxActChainDepth {
		return nil, ErrInvalidActClaim
	}
	var cur map[string]any
	for i := len(chain) - 1; i >= 0; i-- {
		sub := sanitizeLineageToken(chain[i])
		if sub == "" {
			return nil, ErrInvalidActClaim
		}
		node := map[string]any{"sub": sub}
		if cur != nil {
			node["act"] = cur
		}
		cur = node
	}
	return cur, nil
}

// PrimaryRole returns the first resolved role, or "" if none.
func (p *Principal) PrimaryRole() string {
	if p == nil || len(p.Roles) == 0 {
		return ""
	}
	return p.Roles[0]
}

// HasRole checks whether the principal holds the given role (case-insensitive).
func (p *Principal) HasRole(role string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if strings.EqualFold(r, role) {
			return true
		}
	}
	return false
}

// HasScope checks whether the principal holds the given OAuth scope.
func (p *Principal) HasScope(scope string) bool {
	if p == nil {
		return false
	}
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

type principalCtxKey struct{}

// WithPrincipal attaches a verified Principal to ctx.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// FromContext retrieves the verified Principal from ctx, or nil if absent.
func FromContext(ctx context.Context) *Principal {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(principalCtxKey{}).(*Principal)
	return p
}

// Authenticator attempts to authenticate an incoming HTTP request.
// It MUST return (nil, ErrNotApplicable) when the request does not carry credentials
// for this authenticator, or a non-nil error when credentials were present but invalid.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request) (*Principal, error)
}

// Chain tries a sequence of authenticators in priority order.
// If an authenticator returns an error other than ErrNotApplicable, authentication
// fails closed immediately (prevents credential downgrade).
type Chain struct {
	authenticators []Authenticator
}

func NewChain(auths ...Authenticator) *Chain {
	var nonNil []Authenticator
	for _, a := range auths {
		if a != nil {
			nonNil = append(nonNil, a)
		}
	}
	return &Chain{authenticators: nonNil}
}

func (c *Chain) Authenticate(ctx context.Context, r *http.Request) (*Principal, error) {
	if c == nil || len(c.authenticators) == 0 {
		return nil, ErrNotApplicable
	}
	for _, a := range c.authenticators {
		p, err := a.Authenticate(ctx, r)
		if err == nil && p != nil {
			return p, nil
		}
		if err != nil && !errors.Is(err, ErrNotApplicable) {
			return nil, err
		}
	}
	return nil, ErrNotApplicable
}

// ExtractBearer returns the raw token from an Authorization: Bearer <token> header.
func ExtractBearer(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

// MTLSAuthenticator extracts a Principal from a verified client TLS certificate CN
// (when no SPIFFE URI SAN is matched).
type MTLSAuthenticator struct{}

func (m *MTLSAuthenticator) Authenticate(_ context.Context, r *http.Request) (*Principal, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, ErrNotApplicable
	}
	cn := strings.TrimSpace(r.TLS.PeerCertificates[0].Subject.CommonName)
	if cn == "" {
		return nil, ErrNotApplicable
	}
	return &Principal{
		Subject:    cn,
		AuthMethod: "mtls",
	}, nil
}

// RoleLookup resolves an API key to a role name (satisfied by policy.Engine).
type RoleLookup interface {
	GetRole(apiKey string) string
}

// APIKeyAuthenticator authenticates X-API-Key headers via a RoleLookup.
type APIKeyAuthenticator struct {
	Lookup RoleLookup
}

func (a *APIKeyAuthenticator) Authenticate(_ context.Context, r *http.Request) (*Principal, error) {
	if a == nil || a.Lookup == nil {
		return nil, ErrNotApplicable
	}
	apiKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if apiKey == "" {
		return nil, ErrNotApplicable
	}
	role := a.Lookup.GetRole(apiKey)
	if role == "" {
		return nil, ErrUnauthenticated
	}
	return &Principal{
		Subject:    "apikey:" + role,
		AuthMethod: "api_key",
		Roles:      []string{role},
	}, nil
}
