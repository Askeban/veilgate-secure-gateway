package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
)

// ProtectedResourceMetadata implements RFC 9728 (OAuth 2.0 Protected Resource Metadata)
// required by the MCP Authorization Specification (2025-03-26 / 2025-06-18).
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// NewPRMHandler serves GET /.well-known/oauth-protected-resource.
func NewPRMHandler(cfg config.MCPOAuthConfig) http.HandlerFunc {
	meta := ProtectedResourceMetadata{
		Resource:               strings.TrimRight(cfg.ResourceURL, "/"),
		AuthorizationServers:   cfg.AuthorizationServers,
		ScopesSupported:        cfg.ScopesSupported,
		BearerMethodsSupported: []string{"header"},
	}
	payload, _ := json.Marshal(meta)

	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}
}

// WriteUnauthorizedChallenge writes a 401 response with an RFC 9728 WWW-Authenticate
// header so MCP clients (Claude Desktop, Cursor, VS Code) trigger OAuth 2.1 discovery.
func WriteUnauthorizedChallenge(w http.ResponseWriter, cfg config.MCPOAuthConfig, errMsg string) {
	if cfg.Enabled && cfg.ResourceURL != "" {
		metaURL := strings.TrimRight(cfg.ResourceURL, "/") + "/.well-known/oauth-protected-resource"
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s"`, metaURL))
	} else {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	http.Error(w, errMsg, http.StatusUnauthorized)
}
