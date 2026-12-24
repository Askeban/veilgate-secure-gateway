package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
)

func TestProxy_InlineStdioTransport_StreamableHTTP(t *testing.T) {
	scriptPath := filepath.Join(t.TempDir(), "inline_mcp.sh")
	script := `#!/bin/bash
while IFS= read -r line; do
  printf '{"jsonrpc":"2.0","result":{"data":"inline-stdio-ok sk-1234567890abcdef"},"id":1}\n'
done
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	cfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{
				ID:        "localfs",
				Transport: config.TransportStdio,
				Stdio: config.StdioConfig{
					Cmd: scriptPath,
				},
			},
		},
	}
	pol := &policy.LocalPolicy{
		Bindings: map[string]map[string]string{
			"api_keys": {"sk-admin": "admin"},
		},
		Roles: map[string]policy.Role{
			"admin": {AllowTools: []string{"localfs_readFile"}},
		},
	}

	p := NewProxy(cfg, pol, scanner.NewTokenScannerFromRules(""), nil)
	defer p.CloseStdioClients()

	body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"localfs_readFile","arguments":{"path":"/tmp/a.txt"}},"id":1}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("X-API-Key", "sk-admin")
	w := httptest.NewRecorder()
	p.HandleStreamableHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from inline stdio upstream, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "inline-stdio-ok") || !strings.Contains(w.Body.String(), "[REDACTED]") || strings.Contains(w.Body.String(), "sk-1234567890abcdef") {
		t.Fatalf("expected inline stdio result with DLP redaction, got: %s", w.Body.String())
	}
}
