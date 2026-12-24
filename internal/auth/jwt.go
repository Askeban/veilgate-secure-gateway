package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	jwtClockSkew      = 5 * time.Second
	jwksCacheTTL      = 15 * time.Minute
	jwksMinRefreshGap = 10 * time.Second
	maxJWKSBodyBytes  = 2 * 1024 * 1024
)

var (
	ErrInvalidJWT     = errors.New("invalid JWT")
	ErrUnsupportedAlg = errors.New("unsupported JWT alg")
	ErrJWTExpired     = errors.New("JWT expired")
	ErrJWTNotBefore   = errors.New("JWT not yet valid")
	ErrInvalidIssuer  = errors.New("JWT issuer mismatch")
	ErrInvalidAud     = errors.New("JWT audience mismatch")
	ErrKeyNotFound    = errors.New("JWT signing key not found")
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

// KeyStore resolves public keys by kid from static PEMs and/or a remote JWKS URL.
type KeyStore struct {
	jwksURL    string
	httpClient *http.Client

	mu          sync.RWMutex
	staticKeys  map[string]crypto.PublicKey
	cachedKeys  map[string]crypto.PublicKey
	lastFetch   time.Time
	lastAttempt time.Time
}

func NewKeyStore(jwksURL string, httpClient *http.Client) *KeyStore {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &KeyStore{
		jwksURL:    strings.TrimSpace(jwksURL),
		httpClient: httpClient,
		staticKeys: make(map[string]crypto.PublicKey),
		cachedKeys: make(map[string]crypto.PublicKey),
	}
}

func (ks *KeyStore) AddStaticKey(kid string, pub crypto.PublicKey) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.staticKeys[kid] = pub
}

func (ks *KeyStore) AddStaticPEM(kid, raw string) error {
	pub, err := parsePublicKey(raw)
	if err != nil {
		return err
	}
	ks.AddStaticKey(kid, pub)
	return nil
}

func (ks *KeyStore) GetKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	ks.mu.RLock()
	if pub, ok := ks.staticKeys[kid]; ok {
		ks.mu.RUnlock()
		return pub, nil
	}
	if kid == "" && len(ks.staticKeys) == 1 {
		for _, pub := range ks.staticKeys {
			ks.mu.RUnlock()
			return pub, nil
		}
	}
	if time.Since(ks.lastFetch) < jwksCacheTTL {
		if pub, ok := ks.cachedKeys[kid]; ok {
			ks.mu.RUnlock()
			return pub, nil
		}
		if kid == "" && len(ks.cachedKeys) == 1 {
			for _, pub := range ks.cachedKeys {
				ks.mu.RUnlock()
				return pub, nil
			}
		}
	}
	ks.mu.RUnlock()

	if ks.jwksURL == "" {
		return nil, ErrKeyNotFound
	}
	if err := ks.refresh(ctx); err != nil {
		return nil, err
	}

	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if pub, ok := ks.cachedKeys[kid]; ok {
		return pub, nil
	}
	if kid == "" && len(ks.cachedKeys) == 1 {
		for _, pub := range ks.cachedKeys {
			return pub, nil
		}
	}
	return nil, ErrKeyNotFound
}

func (ks *KeyStore) refresh(ctx context.Context) error {
	ks.mu.Lock()
	if time.Since(ks.lastAttempt) < jwksMinRefreshGap && len(ks.cachedKeys) > 0 {
		ks.mu.Unlock()
		return nil
	}
	ks.lastAttempt = time.Now()
	ks.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ks.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := ks.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch JWKS: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes))
	if err != nil {
		return fmt.Errorf("read JWKS: %w", err)
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("decode JWKS: %w", err)
	}
	parsed := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}
	ks.mu.Lock()
	ks.cachedKeys = parsed
	ks.lastFetch = time.Now()
	ks.mu.Unlock()
	return nil
}

func parseJWK(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		eInt := new(big.Int).SetBytes(eBytes).Int64()
		if eInt <= 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(eInt),
		}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 JWK")
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

func parsePublicKey(raw string) (crypto.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		blk, _ := pem.Decode([]byte(trimmed))
		if blk == nil {
			return nil, errors.New("invalid PEM public key")
		}
		return x509.ParsePKIXPublicKey(blk.Bytes)
	}
	b, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, err
		}
	}
	if len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("unsupported raw public key format")
}

// VerifyJWT verifies a compact JWS using RS256, ES256, or EdDSA and returns parsed claims.
func VerifyJWT(ctx context.Context, token string, ks *KeyStore, allowedAlgs map[string]bool) (jwtHeader, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwtHeader{}, nil, ErrInvalidJWT
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, nil, ErrInvalidJWT
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return jwtHeader{}, nil, ErrInvalidJWT
	}
	if allowedAlgs != nil && !allowedAlgs[hdr.Alg] {
		return hdr, nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, hdr.Alg)
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" && hdr.Alg != "EdDSA" {
		return hdr, nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, hdr.Alg)
	}

	pub, err := ks.GetKey(ctx, hdr.Kid)
	if err != nil {
		return hdr, nil, err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return hdr, nil, ErrInvalidJWT
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	switch hdr.Alg {
	case "RS256":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return hdr, nil, ErrInvalidJWT
		}
		digest := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sigBytes); err != nil {
			return hdr, nil, ErrInvalidJWT
		}
	case "ES256":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() || len(sigBytes) != 64 {
			return hdr, nil, ErrInvalidJWT
		}
		rInt := new(big.Int).SetBytes(sigBytes[:32])
		sInt := new(big.Int).SetBytes(sigBytes[32:])
		digest := sha256.Sum256(signingInput)
		if !ecdsa.Verify(ecPub, digest[:], rInt, sInt) {
			return hdr, nil, ErrInvalidJWT
		}
	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(edPub, signingInput, sigBytes) {
			return hdr, nil, ErrInvalidJWT
		}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return hdr, nil, ErrInvalidJWT
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return hdr, nil, ErrInvalidJWT
	}
	return hdr, claims, nil
}

// JWTAuthenticator validates enterprise OIDC/OAuth2 Bearer JWTs against JWKS or static keys.
type JWTAuthenticator struct {
	Keys       *KeyStore
	Issuer     string
	Audience   string
	RolesClaim string // dotted path e.g. "realm_access.roles", "groups", "roles"
	NowFunc    func() time.Time
}

func (j *JWTAuthenticator) Authenticate(ctx context.Context, r *http.Request) (*Principal, error) {
	if j == nil || j.Keys == nil {
		return nil, ErrNotApplicable
	}
	tok := ExtractBearer(r)
	if tok == "" || strings.HasPrefix(tok, GwTokPrefix) {
		return nil, ErrNotApplicable
	}

	_, claims, err := VerifyJWT(ctx, tok, j.Keys, nil)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	if j.NowFunc != nil {
		now = j.NowFunc()
	}

	expUnix, ok := claimInt64(claims, "exp")
	if !ok || now.Add(-jwtClockSkew).Unix() >= expUnix {
		return nil, ErrJWTExpired
	}
	if nbfUnix, ok := claimInt64(claims, "nbf"); ok && now.Add(jwtClockSkew).Unix() < nbfUnix {
		return nil, ErrJWTNotBefore
	}

	iss, _ := claims["iss"].(string)
	if j.Issuer != "" && iss != j.Issuer {
		return nil, ErrInvalidIssuer
	}
	if j.Audience != "" && !claimHasAudience(claims, j.Audience) {
		return nil, ErrInvalidAud
	}

	sub, _ := claims["sub"].(string)
	roles := extractRoles(claims, j.RolesClaim)
	scopes := extractScopes(claims)

	sid := extractSessionID(claims)
	psid, _ := claims["psid"].(string)
	psid = sanitizeLineageToken(psid)
	actChain, err := extractActChain(claims)
	if err != nil {
		return nil, err
	}
	ownerSub := resolveOwnerSubject(sub, actChain)

	return &Principal{
		Subject:         sub,
		AuthMethod:      "jwt",
		Issuer:          iss,
		SessionID:       sid,
		ParentSessionID: psid,
		OwnerSubject:    ownerSub,
		ActChain:        actChain,
		Roles:           roles,
		Scopes:          scopes,
		Claims:          claims,
		RawToken:        tok,
		ExpiresAt:       time.Unix(expUnix, 0),
	}, nil
}

func claimInt64(claims map[string]any, key string) (int64, bool) {
	v, ok := claims[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func claimHasAudience(claims map[string]any, expected string) bool {
	aud, ok := claims["aud"]
	if !ok {
		return false
	}
	switch v := aud.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

func extractRoles(claims map[string]any, claimPath string) []string {
	paths := []string{"roles", "groups", "realm_access.roles"}
	if strings.TrimSpace(claimPath) != "" {
		paths = append([]string{strings.TrimSpace(claimPath)}, paths...)
	}
	for _, p := range paths {
		if vals := lookupStringSlice(claims, p); len(vals) > 0 {
			return vals
		}
	}
	return nil
}

func lookupStringSlice(claims map[string]any, dottedPath string) []string {
	parts := strings.Split(dottedPath, ".")
	var cur any = claims
	for _, part := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[part]
		if !ok {
			return nil
		}
	}
	switch v := cur.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if v == "" {
			return nil
		}
		return strings.Fields(v)
	default:
		return nil
	}
}

func extractScopes(claims map[string]any) []string {
	if s, ok := claims["scope"].(string); ok && s != "" {
		return strings.Fields(s)
	}
	if vals := lookupStringSlice(claims, "scp"); len(vals) > 0 {
		return vals
	}
	if vals := lookupStringSlice(claims, "scopes"); len(vals) > 0 {
		return vals
	}
	return nil
}
