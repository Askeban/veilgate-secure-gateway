package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	ErrUntrustedSPIFFEDomain = errors.New("SPIFFE trust domain not allowed")
	ErrInvalidSPIFFEID       = errors.New("invalid SPIFFE ID")
)

// SPIFFEAuthenticator authenticates workloads presenting either:
//  1. An X.509-SVID over mTLS (extracting spiffe://<trust-domain>/<path> from URI SANs), or
//  2. A JWT-SVID over Authorization: Bearer (where sub starts with "spiffe://").
type SPIFFEAuthenticator struct {
	TrustDomains map[string]bool     // allowed trust domains, e.g. {"corp.internal": true}
	Audience     string              // expected aud for JWT-SVID
	JWTKeys      *KeyStore           // SPIRE OIDC discovery JWKS or static keys
	RoleMappings map[string][]string // exact SPIFFE ID or prefix* -> roles
	NowFunc      func() time.Time
}

func NewSPIFFEAuthenticator(trustDomains []string, audience string, jwtKeys *KeyStore, roleMappings map[string][]string) *SPIFFEAuthenticator {
	td := make(map[string]bool, len(trustDomains))
	for _, d := range trustDomains {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			td[trimmed] = true
		}
	}
	return &SPIFFEAuthenticator{
		TrustDomains: td,
		Audience:     strings.TrimSpace(audience),
		JWTKeys:      jwtKeys,
		RoleMappings: roleMappings,
		NowFunc:      time.Now,
	}
}

func (s *SPIFFEAuthenticator) Authenticate(ctx context.Context, r *http.Request) (*Principal, error) {
	if s == nil {
		return nil, ErrNotApplicable
	}

	// 1. Check X.509-SVID from verified mTLS peer certificate URI SANs.
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		for _, uri := range r.TLS.PeerCertificates[0].URIs {
			if uri != nil && uri.Scheme == "spiffe" {
				return s.buildPrincipal(uri.String(), uri.Host, "spiffe_x509", nil, "", time.Time{})
			}
		}
	}

	// 2. Check JWT-SVID in Authorization: Bearer (peek sub == "spiffe://...").
	tok := ExtractBearer(r)
	if tok != "" && !strings.HasPrefix(tok, GwTokPrefix) && s.JWTKeys != nil && isSPIFFEJWTSVID(tok) {
		_, claims, err := VerifyJWT(ctx, tok, s.JWTKeys, nil)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		if s.NowFunc != nil {
			now = s.NowFunc()
		}
		expUnix, ok := claimInt64(claims, "exp")
		if !ok || now.Add(-jwtClockSkew).Unix() >= expUnix {
			return nil, ErrJWTExpired
		}
		if nbfUnix, ok := claimInt64(claims, "nbf"); ok && now.Add(jwtClockSkew).Unix() < nbfUnix {
			return nil, ErrJWTNotBefore
		}
		if s.Audience != "" && !claimHasAudience(claims, s.Audience) {
			return nil, ErrInvalidAud
		}
		sub, _ := claims["sub"].(string)
		u, err := url.Parse(sub)
		if err != nil || u.Scheme != "spiffe" || u.Host == "" {
			return nil, ErrInvalidSPIFFEID
		}
		return s.buildPrincipal(sub, u.Host, "spiffe_jwt", claims, tok, time.Unix(expUnix, 0))
	}

	return nil, ErrNotApplicable
}

func (s *SPIFFEAuthenticator) buildPrincipal(spiffeID, trustDomain, method string, claims map[string]any, rawToken string, exp time.Time) (*Principal, error) {
	if len(s.TrustDomains) > 0 && !s.TrustDomains[trustDomain] {
		return nil, ErrUntrustedSPIFFEDomain
	}
	roles := s.resolveRoles(spiffeID)
	return &Principal{
		Subject:     spiffeID,
		AuthMethod:  method,
		Issuer:      "spiffe://" + trustDomain,
		SPIFFEID:    spiffeID,
		TrustDomain: trustDomain,
		Roles:       roles,
		Claims:      claims,
		RawToken:    rawToken,
		ExpiresAt:   exp,
	}, nil
}

func (s *SPIFFEAuthenticator) resolveRoles(spiffeID string) []string {
	var out []string
	seen := make(map[string]bool)
	for pattern, roles := range s.RoleMappings {
		matched := false
		if strings.HasSuffix(pattern, "*") {
			matched = strings.HasPrefix(spiffeID, strings.TrimSuffix(pattern, "*"))
		} else {
			matched = spiffeID == pattern
		}
		if matched {
			for _, role := range roles {
				if !seen[role] {
					seen[role] = true
					out = append(out, role)
				}
			}
		}
	}
	return out
}

func isSPIFFEJWTSVID(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var peek struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &peek); err != nil {
		return false
	}
	return strings.HasPrefix(peek.Sub, "spiffe://")
}
