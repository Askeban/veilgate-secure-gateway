package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// GwTokPrefix matches Taintwall's Mode B zero-secret token prefix.
	GwTokPrefix    = "gw_tok."
	defaultMaxJTIs = 10000
)

var (
	ErrGwTokReplayed = errors.New("GW_TOKEN_JTI_REPLAYED")
	gwTokAllowedAlgs = map[string]bool{"EdDSA": true, "ES256": true}
)

// GwTokAuthenticator verifies Taintwall-compatible `gw_tok.<jwt>` tokens
// strictly pinned to EdDSA & ES256 with a bounded jti replay cache.
type GwTokAuthenticator struct {
	Keys     *KeyStore
	Issuer   string
	Audience string
	NowFunc  func() time.Time

	mu       sync.Mutex
	jtiSeen  map[string]int64
	jtiOrder []string
	maxJTIs  int
}

func NewGwTokAuthenticator(ks *KeyStore, issuer, audience string) *GwTokAuthenticator {
	return &GwTokAuthenticator{
		Keys:     ks,
		Issuer:   issuer,
		Audience: audience,
		NowFunc:  time.Now,
		jtiSeen:  make(map[string]int64),
		maxJTIs:  defaultMaxJTIs,
	}
}

func (g *GwTokAuthenticator) Authenticate(ctx context.Context, r *http.Request) (*Principal, error) {
	if g == nil || g.Keys == nil {
		return nil, ErrNotApplicable
	}
	raw := ExtractBearer(r)
	if !strings.HasPrefix(raw, GwTokPrefix) {
		return nil, ErrNotApplicable
	}
	jwtStr := strings.TrimPrefix(raw, GwTokPrefix)

	_, claims, err := VerifyJWT(ctx, jwtStr, g.Keys, gwTokAllowedAlgs)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	if g.NowFunc != nil {
		now = g.NowFunc()
	}

	expUnix, ok := claimInt64(claims, "exp")
	if !ok || now.Add(-jwtClockSkew).Unix() >= expUnix {
		return nil, ErrJWTExpired
	}
	if nbfUnix, ok := claimInt64(claims, "nbf"); ok && now.Add(jwtClockSkew).Unix() < nbfUnix {
		return nil, ErrJWTNotBefore
	}

	iss, _ := claims["iss"].(string)
	if g.Issuer != "" && iss != g.Issuer {
		return nil, ErrInvalidIssuer
	}
	if g.Audience != "" && !claimHasAudience(claims, g.Audience) {
		return nil, ErrInvalidAud
	}

	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, ErrInvalidJWT
	}
	if !g.recordJTI(jti, expUnix, now.Unix()) {
		return nil, ErrGwTokReplayed
	}

	sub, _ := claims["sub"].(string)
	sid := extractSessionID(claims)
	psid, _ := claims["psid"].(string)
	psid = sanitizeLineageToken(psid)
	spiffeID, _ := claims["spiffe_id"].(string)
	actChain, err := extractActChain(claims)
	if err != nil {
		return nil, err
	}
	ownerSub := resolveOwnerSubject(sub, actChain)
	roles := extractRoles(claims, "roles")
	scopes := extractScopes(claims)

	return &Principal{
		Subject:         sub,
		AuthMethod:      "gwtok",
		Issuer:          iss,
		SPIFFEID:        spiffeID,
		SessionID:       sid,
		ParentSessionID: psid,
		TokenJTI:        jti,
		OwnerSubject:    ownerSub,
		ActChain:        actChain,
		Roles:           roles,
		Scopes:          scopes,
		Claims:          claims,
		RawToken:        raw,
		ExpiresAt:       time.Unix(expUnix, 0),
	}, nil
}

func (g *GwTokAuthenticator) recordJTI(jti string, expUnix, nowUnix int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	if prevExp, exists := g.jtiSeen[jti]; exists && prevExp >= nowUnix {
		return false
	}
	if len(g.jtiOrder) >= g.maxJTIs {
		oldest := g.jtiOrder[0]
		g.jtiOrder = g.jtiOrder[1:]
		delete(g.jtiSeen, oldest)
	}
	g.jtiSeen[jti] = expUnix
	g.jtiOrder = append(g.jtiOrder, jti)
	return true
}

// MintEd25519GwTok creates a Taintwall-compatible `gw_tok.<jwt>` signed with Ed25519.
func MintEd25519GwTok(kid string, priv ed25519.PrivateKey, claims map[string]any) (string, error) {
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: kid})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	hEnc := base64.RawURLEncoding.EncodeToString(hdrBytes)
	pEnc := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := hEnc + "." + pEnc
	sig := ed25519.Sign(priv, []byte(signingInput))
	return GwTokPrefix + signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
