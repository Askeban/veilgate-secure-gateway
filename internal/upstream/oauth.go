package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	tokenRefreshSkew     = 30 * time.Second
	maxTokenRespBytes    = 1 * 1024 * 1024
	grantTypeClientCreds = "client_credentials"
	grantTypeExchange    = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"
	tokenTypeAccess      = "urn:ietf:params:oauth:token-type:access_token"
)

// ResolveSecret resolves secrets from:
//   - "env://VAR"
//   - "file:///path/to/secret"
//   - "${VAR}" (os.ExpandEnv)
func ResolveSecret(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "env://") {
		envName := strings.TrimPrefix(s, "env://")
		return strings.TrimSpace(os.Getenv(envName)), nil
	}
	if strings.HasPrefix(s, "file://") {
		path := strings.TrimPrefix(s, "file://")
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read secret file %q: %w", path, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return os.ExpandEnv(s), nil
}

type cachedToken struct {
	AccessToken string
	ExpiresAt   time.Time
}

// OAuthTokenManager caches and refreshes OAuth2 Client Credentials and
// RFC 8693 / RFC 7523 exchanged downstream tokens.
type OAuthTokenManager struct {
	httpClient *http.Client
	mu         sync.RWMutex
	cache      map[string]cachedToken
}

func NewOAuthTokenManager(client *http.Client) *OAuthTokenManager {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &OAuthTokenManager{
		httpClient: client,
		cache:      make(map[string]cachedToken),
	}
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// GetClientCredentialsToken fetches (or returns cached) OAuth2 client_credentials token.
func (m *OAuthTokenManager) GetClientCredentialsToken(ctx context.Context, upstreamID, tokenURL, clientID, clientSecret, scope string) (string, error) {
	cacheKey := "cc:" + upstreamID + ":" + scope
	if tok := m.getCached(cacheKey); tok != "" {
		return tok, nil
	}

	resolvedSecret, err := ResolveSecret(clientSecret)
	if err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("grant_type", grantTypeClientCreds)
	form.Set("client_id", clientID)
	form.Set("client_secret", resolvedSecret)
	if scope != "" {
		form.Set("scope", scope)
	}

	tok, exp, err := m.doTokenRequest(ctx, tokenURL, form)
	if err != nil {
		return "", err
	}
	m.putCached(cacheKey, tok, exp)
	return tok, nil
}

// ExchangeToken performs an RFC 8693 OAuth 2.0 Token Exchange, trading an inbound
// user JWT or SPIFFE JWT-SVID (subjectToken) for a narrowly-scoped downstream token.
func (m *OAuthTokenManager) ExchangeToken(ctx context.Context, upstreamID, subject, tokenURL, clientID, clientSecret, subjectToken, audience, scope string) (string, error) {
	if strings.TrimSpace(subjectToken) == "" {
		return "", errors.New("rfc8693 token exchange requires inbound subject token")
	}
	cacheKey := "ex:" + upstreamID + ":" + subject + ":" + audience + ":" + scope
	if tok := m.getCached(cacheKey); tok != "" {
		return tok, nil
	}

	resolvedSecret, err := ResolveSecret(clientSecret)
	if err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("grant_type", grantTypeExchange)
	form.Set("subject_token", subjectToken)
	form.Set("subject_token_type", tokenTypeJWT)
	form.Set("requested_token_type", tokenTypeAccess)
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	if resolvedSecret != "" {
		form.Set("client_secret", resolvedSecret)
	}
	if audience != "" {
		form.Set("audience", audience)
	}
	if scope != "" {
		form.Set("scope", scope)
	}

	tok, exp, err := m.doTokenRequest(ctx, tokenURL, form)
	if err != nil {
		return "", err
	}
	m.putCached(cacheKey, tok, exp)
	return tok, nil
}

func (m *OAuthTokenManager) doTokenRequest(ctx context.Context, tokenURL string, form url.Values) (string, time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("oauth token request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenRespBytes))
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("oauth token endpoint returned %d: %s", resp.StatusCode, string(body))
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		return "", time.Time{}, errors.New("invalid oauth token response")
	}
	ttl := time.Duration(tr.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return tr.AccessToken, time.Now().Add(ttl), nil
}

func (m *OAuthTokenManager) getCached(key string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.cache[key]
	if !ok || time.Now().Add(tokenRefreshSkew).After(entry.ExpiresAt) {
		return ""
	}
	return entry.AccessToken
}

func (m *OAuthTokenManager) putCached(key, token string, exp time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[key] = cachedToken{AccessToken: token, ExpiresAt: exp}
}
