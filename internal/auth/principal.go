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
	Roles           []string       `json:"roles,omitempty"`
	Scopes          []string       `json:"scopes,omitempty"`
	Claims          map[string]any `json:"claims,omitempty"`
	RawToken        string         `json:"-"`
	ExpiresAt       time.Time      `json:"expires_at,omitempty"`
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
