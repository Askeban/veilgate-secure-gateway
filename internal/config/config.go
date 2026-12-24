package config

import (
	"log/slog"
	"strings"

	"github.com/fsnotify/fsnotify"
	"github.com/spf13/viper"
)

type Config struct {
	Server    ServerConfig     `mapstructure:"server"`
	Auth      AuthConfig       `mapstructure:"auth"`
	Policy    PolicyConfig     `mapstructure:"policy"`
	Security  SecurityConfig   `mapstructure:"security"`
	Telemetry TelemetryConfig  `mapstructure:"telemetry"`
	Log       LogConfig        `mapstructure:"log"`
	Upstreams []UpstreamConfig `mapstructure:"upstreams"`
}

type PolicyConfig struct {
	Engine        string `mapstructure:"engine"`         // "cel" | "opa" | "local" (overrides server.policy_type when set)
	DefaultEffect string `mapstructure:"default_effect"` // "deny" (default) | "allow"
	RulesPath     string `mapstructure:"rules_path"`     // YAML/JSON CEL rules file
}

type SecurityConfig struct {
	ToolPinning ToolPinningConfig `mapstructure:"tool_pinning"`
}

type ToolPinningConfig struct {
	Mode     string            `mapstructure:"mode"`     // "off" | "observe" | "enforce"
	Lockfile string            `mapstructure:"lockfile"` // e.g. "tools.lock.json"
	Pins     map[string]string `mapstructure:"pins"`     // optional inline tool -> sha256
}

type TelemetryConfig struct {
	OTLPEndpoint   string `mapstructure:"otlp_endpoint"`    // e.g. "http://otel-collector:4318/v1/traces"
	ServiceName    string `mapstructure:"service_name"`     // default "veilgate-secure-gateway"
	HashChainAudit bool   `mapstructure:"hash_chain_audit"` // SHA-256 tamper-evident audit chain
}

type AuthConfig struct {
	RequireAuth        bool                 `mapstructure:"require_auth"`
	MCPOAuth           MCPOAuthConfig       `mapstructure:"mcp_oauth"`
	JWT                JWTAuthConfig        `mapstructure:"jwt"`
	SPIFFE             SPIFFEAuthConfig     `mapstructure:"spiffe"`
	TaintwallGwTok     GwTokAuthConfig      `mapstructure:"taintwall_gwtok"`
	IdentitySigner     IdentitySignerConfig `mapstructure:"identity_signer"`
	RoleResolveEnabled bool                 `mapstructure:"role_resolve_enabled"`
	APIKeys            APIKeyAuthConfig     `mapstructure:"api_keys"`
}

type IdentitySignerConfig struct {
	Enabled       bool   `mapstructure:"enabled"`
	KeyID         string `mapstructure:"key_id"`          // kid header for signed assertions / gw_tok
	Issuer        string `mapstructure:"issuer"`          // default "veilgate"
	PrivateKeyPEM string `mapstructure:"private_key_pem"` // env:// or file:// or raw PEM (auto-generates ephemeral Ed25519 if empty)
	TTLSeconds    int    `mapstructure:"ttl_seconds"`     // default 60
}

type MCPOAuthConfig struct {
	Enabled              bool     `mapstructure:"enabled"`
	ResourceURL          string   `mapstructure:"resource_url"`
	AuthorizationServers []string `mapstructure:"authorization_servers"`
	ScopesSupported      []string `mapstructure:"scopes_supported"`
}

type JWTAuthConfig struct {
	Enabled       bool              `mapstructure:"enabled"`
	JWKSURL       string            `mapstructure:"jwks_url"`
	Issuer        string            `mapstructure:"issuer"`
	Audience      string            `mapstructure:"audience"`
	RolesClaim    string            `mapstructure:"roles_claim"`    // e.g. "roles", "groups", "realm_access.roles"
	StaticPubKeys map[string]string `mapstructure:"static_pub_keys"` // optional kid -> PEM public key
}

type SPIFFEAuthConfig struct {
	Enabled         bool                `mapstructure:"enabled"`
	SocketPath      string              `mapstructure:"socket_path"`       // e.g. "unix:///run/spire/sockets/agent.sock"
	TrustDomains    []string            `mapstructure:"trust_domains"`     // e.g. ["corp.internal"]
	JWTSVIDAudience string              `mapstructure:"jwt_svid_audience"` // expected aud for JWT-SVID
	JWKSURL         string              `mapstructure:"jwks_url"`          // SPIRE OIDC discovery JWKS URL
	RoleMappings    map[string][]string `mapstructure:"role_mappings"`     // spiffe_id or prefix* -> roles
}

type GwTokAuthConfig struct {
	Enabled             bool              `mapstructure:"enabled"`
	Issuer              string            `mapstructure:"issuer"`
	Audience            string            `mapstructure:"audience"`
	Ed25519PublicKeys   map[string]string `mapstructure:"ed25519_public_keys"`   // kid -> base64 raw 32B or PEM
	ECDSAP256PublicKeys map[string]string `mapstructure:"ecdsa_p256_public_keys"` // kid -> PEM
}

type APIKeyAuthConfig struct {
	Enabled bool `mapstructure:"enabled"`
}

type ServerConfig struct {
	Addr     string `mapstructure:"addr"`      // e.g., ":8080"
	MTLS     bool   `mapstructure:"mtls"`      // Enable mTLS
	CertFile string `mapstructure:"cert_file"` // Path to server cert
	KeyFile  string `mapstructure:"key_file"`  // Path to server key
	CAFile   string `mapstructure:"ca_file"`   // Path to CA for client verification

	// Policy Config
	PolicyType string    `mapstructure:"policy_type"` // "local" or "opa"
	PolicyPath string    `mapstructure:"policy_path"` // for local json
	OPA        OPAConfig `mapstructure:"opa"`         // for opa config

	// Protocol Features
	SSEEnabled            bool `mapstructure:"sse_enabled"`
	StreamableHTTPEnabled bool `mapstructure:"streamable_http_enabled"`
	AggregationEnabled    bool `mapstructure:"aggregation_enabled"`

	// DLP
	DLPRulesPath    string `mapstructure:"dlp_rules_path"`    // Path to dlp_rules.json
	PairedMode      bool   `mapstructure:"paired_mode"`       // True when paired behind Taintwall (defaults output_dlp_action to "annotate")
	OutputDLPAction string `mapstructure:"output_dlp_action"` // "redact" (standalone default) or "annotate" (paired_mode default)

	// Audit
	Audit AuditConfig `mapstructure:"audit"`

	// Rate Limiting
	RateLimit RateLimitConfig `mapstructure:"rate_limit"`

	// Distributed State (Redis)
	Redis RedisConfig `mapstructure:"redis"`
}

// EffectiveOutputDLPAction returns the resolved output DLP action ("redact" or "annotate").
// Standalone Veilgate defaults to "redact"; when paired_mode is enabled (running behind Taintwall),
// it defaults to "annotate" so Taintwall can virtualize raw secrets into «sec:<32-hex>» handles.
func (s ServerConfig) EffectiveOutputDLPAction() string {
	switch strings.ToLower(strings.TrimSpace(s.OutputDLPAction)) {
	case "annotate":
		return "annotate"
	case "redact":
		return "redact"
	default:
		if s.PairedMode {
			return "annotate"
		}
		return "redact"
	}
}

type OPAConfig struct {
	ServerURL string `mapstructure:"server_url"`
}

type RedisConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	Addr     string `mapstructure:"addr"`     // e.g. "localhost:6379"
	Password string `mapstructure:"password"` // "" for no password
	DB       int    `mapstructure:"db"`       // default 0
}

type AuditConfig struct {
	FilePath string `mapstructure:"file_path"` // e.g., "/var/log/mcp-audit.jsonl"
}

type RateLimitConfig struct {
	DefaultRPS    float64                      `mapstructure:"default_rps"`   // Default requests per second
	DefaultBurst  int                          `mapstructure:"default_burst"` // Default burst size
	RoleOverrides map[string]RateLimitOverride `mapstructure:"role_overrides"`
}

type RateLimitOverride struct {
	RPS   float64 `mapstructure:"rps"`
	Burst int     `mapstructure:"burst"`
}

type LogConfig struct {
	Level  string `mapstructure:"level"`  // debug, info, warn, error
	Format string `mapstructure:"format"` // json, text
}

type AuthType string

const (
	AuthTypeNone          AuthType = "none"
	AuthTypeApiKey        AuthType = "api-key"
	AuthTypeBearer        AuthType = "bearer"
	AuthTypeBasic         AuthType = "basic"
	AuthTypeMTLS          AuthType = "mtls"
	AuthTypeForward       AuthType = "forward"
	AuthTypeClientCreds   AuthType = "oauth2_client_credentials"
	AuthTypeTokenExchange AuthType = "rfc8693_token_exchange"
	AuthTypeSPIFFEJWTSVID AuthType = "spiffe_jwt"
)

type UpstreamTransport string

const (
	TransportHTTPMessage    UpstreamTransport = "http-message"    // Legacy / cmd/adapter: POST <base_url>/message
	TransportStreamableHTTP UpstreamTransport = "streamable-http" // MCP 2025-03-26: POST <base_url> directly
	TransportStdio          UpstreamTransport = "stdio"           // Inline local stdio MCP child process
)

type StdioConfig struct {
	Cmd  string            `mapstructure:"cmd"`
	Args []string          `mapstructure:"args"`
	Env  map[string]string `mapstructure:"env"`
}

type IdentityForwardingConfig struct {
	Mode     string `mapstructure:"mode"`     // "none" | "claims_header" | "signed_jwt" | "taintwall_gwtok"
	Header   string `mapstructure:"header"`   // default "X-Veilgate-Identity" (or "Authorization" for taintwall_gwtok)
	Audience string `mapstructure:"audience"` // target aud for signed_jwt / taintwall_gwtok
}

type UpstreamConfig struct {
	ID                 string                   `mapstructure:"id"`
	BaseURL            string                   `mapstructure:"base_url"`
	Transport          UpstreamTransport        `mapstructure:"transport"` // "http-message", "streamable-http", or "stdio"
	Stdio              StdioConfig              `mapstructure:"stdio"`     // Used when transport == "stdio"
	AuthType           AuthType                 `mapstructure:"auth_type"`
	Auth               map[string]interface{}   `mapstructure:"auth"` // Flexible auth config
	IdentityForwarding IdentityForwardingConfig `mapstructure:"identity_forwarding"`
	// mTLS for Upstream
	ClientCertFile string `mapstructure:"client_cert_file"`
	ClientKeyFile  string `mapstructure:"client_key_file"`
	CAFile         string `mapstructure:"ca_file"`
}

func newViper() *viper.Viper {
	// Use "::" as key delimiter so map keys containing dots (e.g. SPIFFE IDs like
	// "spiffe://corp.internal/agent/*", dotted tool names, or dotted JWKS kids)
	// are not split into nested maps by Viper.
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))

	// Defaults
	v.SetDefault("server::addr", ":8080")
	v.SetDefault("log::level", "info")
	v.SetDefault("log::format", "json")
	v.SetDefault("server::sse_enabled", false)
	v.SetDefault("server::streamable_http_enabled", true)
	v.SetDefault("server::aggregation_enabled", false)
	v.SetDefault("auth::api_keys::enabled", true)
	v.SetDefault("server::dlp_rules_path", "dlp_rules.json")
	v.SetDefault("server::paired_mode", false)
	v.SetDefault("server::output_dlp_action", "")
	v.SetDefault("server::rate_limit::default_rps", 10)
	v.SetDefault("server::rate_limit::default_burst", 20)
	v.SetDefault("server::redis::enabled", false)
	v.SetDefault("server::redis::addr", "localhost:6379")
	v.SetDefault("server::redis::db", 0)

	// Env vars: SMG_SERVER_ADDR -> server::addr
	v.SetEnvPrefix("SMG")
	v.SetEnvKeyReplacer(strings.NewReplacer("::", "_"))
	v.AutomaticEnv()
	return v
}

func LoadConfig(path string) (*Config, error) {
	v := newViper()

	if path != "" {
		v.SetConfigFile(path)
	} else {
		v.AddConfigPath(".")
		v.SetConfigName("config")
		v.SetConfigType("yaml")
	}

	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, err
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// WatchConfig watches the config file for changes and calls the callback with the new config.
// This enables hot-reload when used with Kubernetes ConfigMap mounts or local file edits.
func WatchConfig(path string, callback func(*Config)) {
	v := newViper()

	if path != "" {
		v.SetConfigFile(path)
	} else {
		v.AddConfigPath(".")
		v.SetConfigName("config")
		v.SetConfigType("yaml")
	}

	if err := v.ReadInConfig(); err != nil {
		slog.Warn("Config watch: failed to read initial config", "err", err)
		return
	}

	v.OnConfigChange(func(e fsnotify.Event) {
		slog.Info("Config file changed, reloading", "file", e.Name)
		cfg, err := LoadConfig(v.ConfigFileUsed())
		if err != nil {
			slog.Error("Config reload failed to unmarshal", "err", err)
			return
		}
		callback(cfg)
	})
	v.WatchConfig()
	slog.Info("Config file watch enabled", "path", v.ConfigFileUsed())
}
