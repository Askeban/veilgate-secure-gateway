package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadConfig_PreservesDottedMapKeys(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	yamlData := `
server:
  addr: ":8443"
auth:
  require_auth: true
  spiffe:
    enabled: true
    trust_domains: ["corp.internal"]
    role_mappings:
      "spiffe://corp.internal/agent/*": ["finance-agent", "reader"]
      "spiffe://prod.us-east.corp.internal/ns/ai/sa/bot": ["admin"]
  taintwall_gwtok:
    enabled: true
    ed25519_public_keys:
      "key.v1.prod": "dGVzdGtleQ=="
security:
  tool_pinning:
    mode: "enforce"
    pins:
      "k8s.get_pods": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`
	if err := os.WriteFile(cfgPath, []byte(yamlData), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed on dotted map keys: %v", err)
	}

	gotRoles := cfg.Auth.SPIFFE.RoleMappings["spiffe://corp.internal/agent/*"]
	wantRoles := []string{"finance-agent", "reader"}
	if !reflect.DeepEqual(gotRoles, wantRoles) {
		t.Fatalf("role_mappings[spiffe://corp.internal/agent/*] = %v, want %v", gotRoles, wantRoles)
	}

	gotNested := cfg.Auth.SPIFFE.RoleMappings["spiffe://prod.us-east.corp.internal/ns/ai/sa/bot"]
	if !reflect.DeepEqual(gotNested, []string{"admin"}) {
		t.Fatalf("multi-dot SPIFFE ID role mapping = %v, want [admin]", gotNested)
	}

	if got := cfg.Auth.TaintwallGwTok.Ed25519PublicKeys["key.v1.prod"]; got != "dGVzdGtleQ==" {
		t.Fatalf("dotted kid key = %q, want dGVzdGtleQ==", got)
	}

	if got := cfg.Security.ToolPinning.Pins["k8s.get_pods"]; len(got) != 64 {
		t.Fatalf("dotted tool pin = %q, want 64-hex hash", got)
	}
}

func TestLoadConfig_EnvOverrideWithCustomDelimiter(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  addr: \":8080\"\n"), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("SMG_SERVER_ADDR", ":9999")
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if cfg.Server.Addr != ":9999" {
		t.Fatalf("Server.Addr = %q, want :9999", cfg.Server.Addr)
	}
}
