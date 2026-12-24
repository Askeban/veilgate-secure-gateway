package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/audit"
	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
	"github.com/Askeban/veilgate-secure-gateway/internal/cache"
	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/identity"
	"github.com/Askeban/veilgate-secure-gateway/internal/metrics"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
	"github.com/Askeban/veilgate-secure-gateway/internal/security"
	"github.com/Askeban/veilgate-secure-gateway/internal/telemetry"
	"github.com/Askeban/veilgate-secure-gateway/internal/upstream"

	"github.com/google/uuid"
	"github.com/sony/gobreaker"
	"golang.org/x/time/rate"
)

const maxBodyBytes = 10 * 1024 * 1024 // 10 MiB

type Proxy struct {
	mu        sync.RWMutex
	client    *http.Client            // Default client
	clients   map[string]*http.Client // Custom clients per upstream
	upstreams map[string]config.UpstreamConfig
	policy          policy.Engine
	scanner         scanner.StreamInspector // Upgrade interface
	outputDLPAction string                  // "redact" | "annotate" (paired_mode)
	redis           *cache.Client           // Distributed cache
	authChain   auth.Authenticator      // Optional enterprise/SPIFFE/Taintwall auth chain
	authCfg     config.AuthConfig
	signer      *auth.IdentitySigner        // Optional Ed25519 identity assertion / Taintwall gw_tok minter
	pinner      *security.ToolPinner        // Optional Taintwall-compatible SHA-256 tool pinner
	oauthMgr     *upstream.OAuthTokenManager     // OAuth2 client_credentials & RFC 8693 token exchange
	stdioClients map[string]*upstream.StdioClient // Inline stdio MCP child processes (transport: "stdio")
	tracer       *telemetry.Exporter             // Optional async OTLP/HTTP trace exporter
	eventBus    *telemetry.EventBus         // Live SSE RBAC/MCP event stream for Taintwall DAG ingestion
	healthStop  context.CancelFunc
	sessions    sync.Map                // map[string]SessionState (SSE session ID -> state)
	mcpSessions sync.Map                // map[string]streamableSession (Streamable HTTP Mcp-Session-Id -> state)

	breakers       map[string]*gobreaker.CircuitBreaker
	limiters       sync.Map // map[string]*rate.Limiter (API Key -> Limiter)
	rateLimitCfg   config.RateLimitConfig
	upstreamHealth sync.Map // map[string]bool (upstream ID -> healthy)

	// Tool cache: stores all namespaced tools (unfiltered)
	toolCache     []cachedTool
	toolCacheTime time.Time
	toolCacheMu   sync.RWMutex
	toolCacheTTL  time.Duration // default 5 min
}

type cachedTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type SessionState struct {
	Chan    chan []byte
	Headers http.Header
	Done    chan struct{}
}

func NewProxy(cfg *config.Config, pol policy.Engine, sc scanner.StreamInspector, redisClient *cache.Client) *Proxy {
	// Initialize upstreams map and clients
	// Initialize upstreams map and clients
	upstreams := make(map[string]config.UpstreamConfig)
	clients := make(map[string]*http.Client)
	breakers := make(map[string]*gobreaker.CircuitBreaker)
	stdioClients := make(map[string]*upstream.StdioClient)
	defaultClient := &http.Client{Timeout: 30 * time.Second}

	for _, u := range cfg.Upstreams {
		upstreams[u.ID] = u
		if u.Transport == config.TransportStdio {
			stdioClients[u.ID] = upstream.NewStdioClient(u.Stdio)
		}

		// Check for mTLS config
		if u.ClientCertFile != "" || u.CAFile != "" {
			tlsConfig, err := identity.LoadClientTLSConfig(u.ClientCertFile, u.ClientKeyFile, u.CAFile)
			if err != nil {
				slog.Error("Failed to load mTLS for upstream", "upstream", u.ID, "err", err)
				clients[u.ID] = defaultClient
				continue
			}
			clients[u.ID] = &http.Client{
				Timeout: 30 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: tlsConfig,
				},
			}
		} else {
			clients[u.ID] = defaultClient
		}

		// Initialize Circuit Breaker per Upstream
		st := gobreaker.Settings{
			Name:        u.ID,
			MaxRequests: 1, // Half-open requests
			Interval:    60 * time.Second,
			Timeout:     30 * time.Second,
			ReadyToTrip: func(counts gobreaker.Counts) bool {
				failureRatio := float64(counts.TotalFailures) / float64(counts.Requests)
				return counts.Requests >= 5 && failureRatio >= 0.5
			},
		}
		breakers[u.ID] = gobreaker.NewCircuitBreaker(st)
	}

	return &Proxy{
		client:       defaultClient,
		clients:      clients,
		upstreams:    upstreams,
		policy:          pol,
		scanner:         sc,
		outputDLPAction: cfg.Server.EffectiveOutputDLPAction(),
		breakers:        breakers,
		redis:        redisClient,
		authCfg:      cfg.Auth,
		oauthMgr:     upstream.NewOAuthTokenManager(defaultClient),
		stdioClients: stdioClients,
		eventBus:     telemetry.NewEventBus(),
		rateLimitCfg: cfg.Server.RateLimit,
		toolCacheTTL: 5 * time.Minute,
	}
}

// EventBus returns the live MCP/RBAC event bus (for GET /internal/events/stream).
func (p *Proxy) EventBus() *telemetry.EventBus {
	return p.eventBus
}

// SetAuthenticator configures the inbound Authenticator chain (OIDC/JWT, SPIFFE, Taintwall gw_tok, mTLS, API key).
func (p *Proxy) SetAuthenticator(a auth.Authenticator) {
	p.authChain = a
}

// SetIdentitySigner configures the outbound Ed25519 identity assertion / Taintwall gw_tok minter.
func (p *Proxy) SetIdentitySigner(s *auth.IdentitySigner) {
	p.signer = s
}

// SetToolPinner configures Taintwall-compatible SHA-256 tool definition pinning.
func (p *Proxy) SetToolPinner(tp *security.ToolPinner) {
	p.pinner = tp
}

// SetTracer configures the async OTLP/HTTP trace exporter.
func (p *Proxy) SetTracer(exp *telemetry.Exporter) {
	p.tracer = exp
}

// CloseStdioClients terminates all inline stdio MCP subprocesses cleanly.
func (p *Proxy) CloseStdioClients() {
	p.mu.Lock()
	clients := p.stdioClients
	p.stdioClients = make(map[string]*upstream.StdioClient)
	p.mu.Unlock()
	for _, sc := range clients {
		sc.Close()
	}
}

func (p *Proxy) getStdioClient(id string) (*upstream.StdioClient, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	sc, ok := p.stdioClients[id]
	return sc, ok
}

// StopHealthChecks stops the background upstream health-check goroutine cleanly.
func (p *Proxy) StopHealthChecks() {
	p.mu.Lock()
	cancel := p.healthStop
	p.healthStop = nil
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ReloadConfig updates proxy internals when config changes (hot-reload)
func (p *Proxy) ReloadConfig(cfg *config.Config) {
	newUpstreams := make(map[string]config.UpstreamConfig, len(cfg.Upstreams))
	newClients := make(map[string]*http.Client, len(cfg.Upstreams))
	newBreakers := make(map[string]*gobreaker.CircuitBreaker, len(cfg.Upstreams))
	newStdio := make(map[string]*upstream.StdioClient)

	for _, u := range cfg.Upstreams {
		newUpstreams[u.ID] = u
		if u.Transport == config.TransportStdio {
			newStdio[u.ID] = upstream.NewStdioClient(u.Stdio)
		}
		if u.ClientCertFile != "" || u.CAFile != "" {
			tlsConfig, err := identity.LoadClientTLSConfig(u.ClientCertFile, u.ClientKeyFile, u.CAFile)
			if err != nil {
				slog.Error("Failed to load mTLS for upstream on reload", "upstream", u.ID, "err", err)
				newClients[u.ID] = p.client
			} else {
				newClients[u.ID] = &http.Client{
					Timeout: 30 * time.Second,
					Transport: &http.Transport{
						TLSClientConfig: tlsConfig,
					},
				}
			}
		} else {
			newClients[u.ID] = p.client
		}

		newBreakers[u.ID] = gobreaker.NewCircuitBreaker(gobreaker.Settings{
			Name:        u.ID,
			MaxRequests: 1,
			Interval:    60 * time.Second,
			Timeout:     30 * time.Second,
			ReadyToTrip: func(counts gobreaker.Counts) bool {
				failureRatio := float64(counts.TotalFailures) / float64(counts.Requests)
				return counts.Requests >= 5 && failureRatio >= 0.5
			},
		})
	}

	var reloadedScanner scanner.StreamInspector
	if cfg.Server.DLPRulesPath != "" {
		sc, err := scanner.NewTokenScannerFromRulesStrict(cfg.Server.DLPRulesPath)
		if err != nil {
			slog.Error("Config reload: failed to load DLP rules, retaining active scanner", "path", cfg.Server.DLPRulesPath, "err", err)
		} else {
			reloadedScanner = sc
		}
	}

	p.mu.Lock()
	oldStdio := p.stdioClients
	p.upstreams = newUpstreams
	p.clients = newClients
	p.breakers = newBreakers
	p.stdioClients = newStdio
	p.rateLimitCfg = cfg.Server.RateLimit
	p.outputDLPAction = cfg.Server.EffectiveOutputDLPAction()
	if reloadedScanner != nil {
		p.scanner = reloadedScanner
	}
	p.mu.Unlock()

	for _, sc := range oldStdio {
		sc.Close()
	}

	// Clear limiters safely without copying sync.Map
	p.limiters.Range(func(key, _ any) bool {
		p.limiters.Delete(key)
		return true
	})
	slog.Info("Proxy config reloaded", "upstreams", len(newUpstreams))
}

func (p *Proxy) getUpstream(id string) (config.UpstreamConfig, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	u, ok := p.upstreams[id]
	return u, ok
}

func (p *Proxy) getScanner() scanner.StreamInspector {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.scanner
}

func (p *Proxy) scanOutputWithPolicy(raw string) (safeBody string, redacted bool, dlpHits []string) {
	p.mu.RLock()
	sc := p.scanner
	action := p.outputDLPAction
	p.mu.RUnlock()

	if sc == nil {
		return raw, false, nil
	}
	if action == "annotate" {
		if annotator, ok := sc.(scanner.OutputAnnotator); ok {
			return raw, false, annotator.ScanOutputAnnotate(raw)
		}
	}
	out := sc.ScanOutput(raw)
	return out, out != raw, nil
}

func stripDLPHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-dlp-") {
			h.Del(k)
		}
	}
}

func (p *Proxy) snapshotUpstreams() map[string]config.UpstreamConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cp := make(map[string]config.UpstreamConfig, len(p.upstreams))
	for k, v := range p.upstreams {
		cp[k] = v
	}
	return cp
}

func (p *Proxy) getClient(id string) *http.Client {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if c, ok := p.clients[id]; ok {
		return c
	}
	return p.client
}

func (p *Proxy) getBreaker(id string) (*gobreaker.CircuitBreaker, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cb, ok := p.breakers[id]
	return cb, ok
}

func (p *Proxy) getRateLimitCfg() config.RateLimitConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.rateLimitCfg
}

func (p *Proxy) getLimiter(apiKey string, role string) *rate.Limiter {
	rlCfg := p.getRateLimitCfg()
	rps := rlCfg.DefaultRPS
	burst := rlCfg.DefaultBurst

	if override, ok := rlCfg.RoleOverrides[role]; ok {
		rps = override.RPS
		burst = override.Burst
	}

	if rps <= 0 {
		rps = 10
	}
	if burst <= 0 {
		burst = 20
	}
	limiter, _ := p.limiters.LoadOrStore(apiKey, rate.NewLimiter(rate.Limit(rps), burst))
	return limiter.(*rate.Limiter)
}

// allowRequest determines if an API key is allowed to make a request based on limits.
func (p *Proxy) allowRequest(apiKey string, role string) bool {
	rlCfg := p.getRateLimitCfg()
	rps := rlCfg.DefaultRPS
	if override, ok := rlCfg.RoleOverrides[role]; ok {
		rps = override.RPS
	}

	if rps <= 0 {
		rps = 10
	}

	if p.redis != nil && p.redis.Underlying() != nil {
		ctx := context.Background()
		key := fmt.Sprintf("rl:%s", apiKey)

		// Simple Redis rate limiter (sliding window approximation using Exists & Incr)
		count, err := p.redis.Underlying().Incr(ctx, key).Result()
		if err != nil {
			slog.Warn("Redis rate limiting failed, falling back to local memory", "err", err)
			return p.getLimiter(apiKey, role).Allow()
		}

		if count == 1 {
			// First request in the second, set exact expiration
			p.redis.Underlying().Expire(ctx, key, time.Second)
		}

		if count > int64(rps) {
			slog.Debug("Rate limit exceeded via Redis", "key", apiKey, "count", count)
			return false
		}
		return true
	}

	// Local Memory Fallback
	return p.getLimiter(apiKey, role).Allow()
}

// StartHealthChecks begins periodic health checking of all upstreams.
func (p *Proxy) StartHealthChecks(interval time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	p.mu.Lock()
	if p.healthStop != nil {
		p.healthStop()
	}
	p.healthStop = cancel
	p.mu.Unlock()

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for id, u := range p.snapshotUpstreams() {
					if u.Transport == config.TransportStdio {
						p.upstreamHealth.Store(id, true)
						continue
					}
					healthURL := strings.TrimRight(u.BaseURL, "/") + "/healthz"
					client := p.getClient(id)
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
					if err != nil {
						continue
					}
					resp, err := client.Do(req)
					healthy := err == nil && resp != nil && resp.StatusCode == http.StatusOK
					if resp != nil {
						resp.Body.Close()
					}
					p.upstreamHealth.Store(id, healthy)
					if !healthy {
						slog.Warn("Upstream health check failed", "upstream", id, "err", err)
					}
				}
			}
		}
	}()
}

// GetUpstreamHealth returns health status of all upstreams
func (p *Proxy) GetUpstreamHealth() map[string]bool {
	status := make(map[string]bool)
	p.upstreamHealth.Range(func(key, value any) bool {
		status[key.(string)] = value.(bool)
		return true
	})
	return status
}

// SetUpstreamHealth sets health status for a specific upstream (used in tests and manual overrides)
func (p *Proxy) SetUpstreamHealth(id string, healthy bool) {
	p.upstreamHealth.Store(id, healthy)
}

// HandleRequest processes an incoming JSON-RPC request
func (p *Proxy) HandleRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 1. Identify Upstream based on URL path or header.
	// Convention: /mcp/{upstreamID}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/mcp/"), "/")
	if len(parts) < 1 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	upstreamID := parts[0]

	upstream, ok := p.getUpstream(upstreamID)
	if !ok {
		metrics.HTTPRequestsTotal.WithLabelValues("POST", "404", upstreamID).Inc()
		p.writeRPCError(w, nil, -32004, "Upstream server not found")
		return
	}

	defer func(start time.Time) {
		metrics.HTTPRequestDuration.WithLabelValues("POST", upstreamID).Observe(time.Since(start).Seconds())
	}(time.Now())

	// 2. Read Body (bounded to prevent OOM DoS)
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}
	// Important: restore body for later if needed, but we used bytes for Unmarshal
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	// Audit Setup
	auditID := uuid.New().String()
	auditRec := &audit.AuditRecord{
		Timestamp:    time.Now(),
		EventID:      auditID,
		UserIdentity: r.RemoteAddr, // Default to IP, enrich with mTLS later if avail
		Action:       "proxy_request",
		InputHash:    audit.ComputeHash(bodyBytes),
		Status:       "pending",
	}
	// Checks for mTLS identity
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		auditRec.UserIdentity = r.TLS.PeerCertificates[0].Subject.CommonName
	}

	var req JSONRPCReq
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		auditRec.Status = "error_json"
		auditRec.Log()
		p.writeRPCError(w, nil, -32700, "Parse error")
		return
	}

	// X-Request-ID: read from header or generate
	requestID := r.Header.Get("X-Request-ID")
	if requestID == "" {
		requestID = uuid.New().String()
	}
	auditRec.RequestID = requestID

	// 2.1 Unified Authentication (OIDC/JWT, SPIFFE, Taintwall gw_tok, mTLS, API Key)
	principal, authErr := p.authenticateRequest(r)
	if authErr != nil && !errors.Is(authErr, auth.ErrNotApplicable) {
		auth.WriteUnauthorizedChallenge(w, p.authCfg.MCPOAuth, "Unauthorized: "+authErr.Error())
		return
	}
	if principal == nil && p.authCfg.RequireAuth {
		auth.WriteUnauthorizedChallenge(w, p.authCfg.MCPOAuth, "Unauthorized: credentials required")
		return
	}

	apiKey := r.Header.Get("X-API-Key")
	role := ""
	rlKey := apiKey
	if principal != nil {
		role = principal.PrimaryRole()
		auditRec.UserIdentity = principal.Subject
		auditRec.AuthMethod = principal.AuthMethod
		auditRec.SPIFFEID = principal.SPIFFEID
		if rlKey == "" {
			rlKey = principal.Subject
		}
	} else {
		role = p.policy.GetRole(apiKey)
	}
	r.Header.Del("X-Owner-Subject")
	r.Header.Del("X-Act-Chain")
	auditRec.SessionID = auth.ResolveSessionID(principal, r.Header.Get("X-Session-ID"))
	auditRec.AgentID = strings.TrimSpace(r.Header.Get("X-Agent-ID"))
	auditRec.TraceID = parseTraceparent(r.Header.Get("traceparent"))

	// Rate Limit Check
	if !p.allowRequest(rlKey, role) {
		metrics.RateLimitsExceededTotal.WithLabelValues(role).Inc()
		metrics.HTTPRequestsTotal.WithLabelValues("POST", "429", upstreamID).Inc()
		p.writeRPCError(w, req.ID, -32005, "Rate limit exceeded")
		return
	}

	// Tool Permission Check
	toolName, funcName := splitTool(req.Method)

	// Defer check if method is standard MCP tools/call, because the real tool is inside params.
	if toolName != "tools/call" && toolName != "call_tool" {
		dec := p.evaluatePolicy(policy.EvalRequest{
			Principal: principal,
			Method:    req.Method,
			Upstream:  upstreamID,
			Tool:      toolName,
		})
		auditRec.PolicyRuleID = dec.RuleID
		if !dec.Allow {
			metrics.PolicyEvaluationsTotal.WithLabelValues("allow_tool", role, "deny").Inc()
			metrics.HTTPRequestsTotal.WithLabelValues("POST", "403", upstreamID).Inc()
			p.publishToolEvent(auditRec, principal, upstreamID, "deny", false)
			p.writeRPCError(w, req.ID, -32001, "Permission Denied: Tool not allowed")
			return
		}
		metrics.PolicyEvaluationsTotal.WithLabelValues("allow_tool", role, "allow").Inc()
	}

	if funcName != "" && !p.policy.AllowFunction(role, req.Method) {
		metrics.PolicyEvaluationsTotal.WithLabelValues("allow_function", role, "deny").Inc()
		metrics.HTTPRequestsTotal.WithLabelValues("POST", "403", upstreamID).Inc()
		p.writeRPCError(w, req.ID, -32001, "Permission Denied: Function not allowed")
		return
	}
	if funcName != "" {
		metrics.PolicyEvaluationsTotal.WithLabelValues("allow_function", role, "allow").Inc()
	}

	// Policy Check for tools/call (specific audit logging + CEL args)
	if req.Method == "tools/call" || req.Method == "call_tool" {
		auditRec.Action = "tools/call"
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &params)
		auditRec.ToolName = params.Name

		dec := p.evaluatePolicy(policy.EvalRequest{
			Principal: principal,
			Method:    req.Method,
			Upstream:  upstreamID,
			Tool:      auditRec.ToolName,
			Arguments: params.Arguments,
		})
		auditRec.PolicyRuleID = dec.RuleID
		if !dec.Allow {
			auditRec.Status = "denied_policy"
			auditRec.Log()
			p.publishToolEvent(auditRec, principal, upstreamID, "deny", false)
			p.writeRPCError(w, req.ID, -32001, "Policy denied tool: "+auditRec.ToolName)
			return
		}
	}

	// Input Scan (JSON-aware + race-safe scanner snapshot)
	if sc := p.getScanner(); sc != nil {
		if valid, reason := scanner.ScanJSONArguments(sc, req.Params); !valid {
			metrics.DLPViolationsTotal.WithLabelValues("input").Inc()
			auditRec.Status = "security_block_input"
			auditRec.Log()
			p.publishToolEvent(auditRec, principal, upstreamID, "dlp_block", false)
			metrics.HTTPRequestsTotal.WithLabelValues("POST", "403", upstreamID).Inc()
			p.writeRPCError(w, req.ID, -32003, "Security Block: "+reason)
			return
		}
	}

	slog.Debug("Forwarding request", "method", req.Method, "upstream", upstreamID, "role", role)

	// 3. Forward to Upstream
	startTime := time.Now()
	upstreamResp, err := p.forwardWithPrincipal(r.Context(), r.Header, upstream, bodyBytes, principal, auditRec.SessionID)
	auditRec.Latency = time.Since(startTime).Milliseconds()

	if err != nil {
		metrics.HTTPRequestsTotal.WithLabelValues("POST", "502", upstreamID).Inc()
		auditRec.Status = "error_upstream"
		auditRec.Log()
		p.writeRPCError(w, req.ID, -32002, "Upstream error: "+err.Error())
		return
	}
	defer upstreamResp.Body.Close()

	// Read Response Body for Hashing (bounded + fail closed on overflow)
	respBodyBytes, readErr := io.ReadAll(io.LimitReader(upstreamResp.Body, maxBodyBytes+1))
	if readErr != nil {
		metrics.HTTPRequestsTotal.WithLabelValues("POST", "500", upstreamID).Inc()
		auditRec.Status = "error_read_response"
		auditRec.Log()
		p.writeRPCError(w, req.ID, -32002, "Failed to read upstream response")
		return
	}
	if int64(len(respBodyBytes)) > maxBodyBytes {
		metrics.HTTPRequestsTotal.WithLabelValues("POST", "502", upstreamID).Inc()
		auditRec.Status = "error_response_too_large"
		auditRec.Log()
		p.writeRPCError(w, req.ID, -32002, "Upstream response exceeds maximum allowed size")
		return
	}
	auditRec.OutputHash = audit.ComputeHash(respBodyBytes)

	if upstreamResp.StatusCode != http.StatusOK {
		// Never log raw upstream error bodies (may contain secrets); redact emitted error envelope.
		slog.Error("Upstream responded with non-200 status", "upstream", upstreamID, "status", upstreamResp.StatusCode, "bytes", len(respBodyBytes), "output_hash", auditRec.OutputHash)
		stripDLPHeaders(w.Header())
		var rpcErrResp JSONRPCResp
		if json.Unmarshal(respBodyBytes, &rpcErrResp) == nil && rpcErrResp.Error != nil {
			errMsg := rpcErrResp.Error.Message
			if sc := p.getScanner(); sc != nil {
				errMsg = sc.ScanOutput(errMsg)
			}
			p.writeRPCError(w, req.ID, rpcErrResp.Error.Code, errMsg)
		} else {
			p.writeRPCError(w, req.ID, -32002, fmt.Sprintf("Upstream error: status %d", upstreamResp.StatusCode))
		}
		return
	}

	// 4. Output Scan & Write
	safeBody, redacted, dlpHits := p.scanOutputWithPolicy(string(respBodyBytes))

	// Audit Redaction / Annotation Check
	if redacted {
		auditRec.Status = "success_redacted"
		auditRec.OutputHash = audit.ComputeHash([]byte(safeBody))
	} else if len(dlpHits) > 0 {
		auditRec.Status = "success_annotated"
		auditRec.OutputHash = audit.ComputeHash([]byte(safeBody))
	} else {
		auditRec.Status = "success"
	}
	auditRec.Log()
	p.publishToolEvent(auditRec, principal, upstreamID, "allow", redacted)

	// Copy upstream response headers FIRST while skipping untrusted X-DLP-* and stale Content-Length.
	for k, vv := range upstreamResp.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-dlp-") || lk == "content-length" {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	stripDLPHeaders(w.Header())
	if len(dlpHits) > 0 {
		w.Header().Set("X-DLP-Hits", strings.Join(dlpHits, ","))
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(safeBody)))
	w.Header().Set("X-Request-ID", requestID)
	w.WriteHeader(upstreamResp.StatusCode)
	w.Write([]byte(safeBody))

	metrics.HTTPRequestsTotal.WithLabelValues("POST", fmt.Sprintf("%d", upstreamResp.StatusCode), upstreamID).Inc()
}

func splitTool(method string) (string, string) {
	parts := strings.Split(method, ".")
	if len(parts) > 0 {
		return parts[0], method
	}
	return method, ""
}

func (p *Proxy) forward(originalHeaders http.Header, u config.UpstreamConfig, body []byte) (*http.Response, error) {
	return p.forwardWithContext(context.Background(), originalHeaders, u, body)
}

func (p *Proxy) injectAuth(originalHeaders http.Header, req *http.Request, u config.UpstreamConfig) {
	p.injectAuthWithPrincipal(req.Context(), originalHeaders, req, u, nil, "")
}

func (p *Proxy) injectAuthWithPrincipal(ctx context.Context, originalHeaders http.Header, req *http.Request, u config.UpstreamConfig, principal *auth.Principal, sessionID string) {
	switch u.AuthType {
	case config.AuthTypeApiKey:
		if key, ok := u.Auth["key"].(string); ok {
			header := "Authorization"
			if h, exists := u.Auth["header"].(string); exists {
				header = h
			}
			if resolved, err := upstream.ResolveSecret(key); err == nil && resolved != "" {
				req.Header.Set(header, resolved)
			}
		}
	case config.AuthTypeBearer:
		if token, ok := u.Auth["token"].(string); ok {
			if resolved, err := upstream.ResolveSecret(token); err == nil && resolved != "" {
				req.Header.Set("Authorization", "Bearer "+resolved)
			}
		}
	case config.AuthTypeForward:
		// Forward the Authorization header from the original client request
		if originalHeaders != nil {
			headerToForward := "Authorization"
			if h, exists := u.Auth["header"].(string); exists {
				headerToForward = h
			}
			if val := originalHeaders.Get(headerToForward); val != "" {
				req.Header.Set(headerToForward, val)
			}
		}
	case config.AuthTypeClientCreds:
		if p.oauthMgr != nil {
			tokenURL, _ := u.Auth["token_url"].(string)
			clientID, _ := u.Auth["client_id"].(string)
			clientSecret, _ := u.Auth["client_secret"].(string)
			scope, _ := u.Auth["scope"].(string)
			if tok, err := p.oauthMgr.GetClientCredentialsToken(ctx, u.ID, tokenURL, clientID, clientSecret, scope); err == nil {
				req.Header.Set("Authorization", "Bearer "+tok)
			} else {
				slog.Warn("OAuth2 client_credentials fetch failed", "upstream", u.ID, "err", err)
			}
		}
	case config.AuthTypeTokenExchange:
		if p.oauthMgr != nil && principal != nil {
			tokenURL, _ := u.Auth["token_url"].(string)
			clientID, _ := u.Auth["client_id"].(string)
			clientSecret, _ := u.Auth["client_secret"].(string)
			audience, _ := u.Auth["audience"].(string)
			scope, _ := u.Auth["scope"].(string)
			if tok, err := p.oauthMgr.ExchangeToken(ctx, u.ID, principal.Subject, tokenURL, clientID, clientSecret, principal.RawToken, audience, scope); err == nil {
				req.Header.Set("Authorization", "Bearer "+tok)
			} else {
				slog.Warn("RFC 8693 token exchange failed", "upstream", u.ID, "subject", principal.Subject, "err", err)
			}
		}
	}

	// Outbound Identity Propagation (Signed JWT / Taintwall gw_tok / Claims Header)
	switch strings.ToLower(strings.TrimSpace(u.IdentityForwarding.Mode)) {
	case "claims_header":
		if principal != nil {
			hdr := u.IdentityForwarding.Header
			if hdr == "" {
				hdr = "X-Veilgate-Identity"
			}
			b, _ := json.Marshal(map[string]any{
				"subject":     principal.Subject,
				"auth_method": principal.AuthMethod,
				"spiffe_id":   principal.SPIFFEID,
				"roles":       principal.Roles,
				"scopes":      principal.Scopes,
			})
			req.Header.Set(hdr, string(b))
		}
	case "signed_jwt":
		if p.signer != nil && principal != nil {
			hdr := u.IdentityForwarding.Header
			if hdr == "" {
				hdr = "X-Veilgate-Identity"
			}
			if tok, err := p.signer.MintIdentityJWT(principal, u.IdentityForwarding.Audience, sessionID); err == nil {
				req.Header.Set(hdr, tok)
			}
		}
	case "taintwall_gwtok":
		if p.signer != nil && principal != nil {
			hdr := u.IdentityForwarding.Header
			if hdr == "" {
				hdr = "Authorization"
			}
			if tok, err := p.signer.MintTaintwallGwTok(principal, u.IdentityForwarding.Audience, sessionID); err == nil {
				if strings.EqualFold(hdr, "Authorization") {
					req.Header.Set(hdr, "Bearer "+tok)
				} else {
					req.Header.Set(hdr, tok)
				}
			}
		}
	}
}

func (p *Proxy) writeRPCError(w http.ResponseWriter, id any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(JSONRPCResp{
		JSONRPC: "2.0",
		Error:   &RPCError{Code: code, Message: msg},
		ID:      id,
	})
}

// HandleSSEConn establishes an SSE connection with the client
func (p *Proxy) HandleSSEConn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}

	sessionID := uuid.New().String()
	msgChan := make(chan []byte, 100)
	doneChan := make(chan struct{})
	p.sessions.Store(sessionID, SessionState{
		Chan:    msgChan,
		Headers: r.Header.Clone(), // Capture headers for AuthTypeForward
		Done:    doneChan,
	})
	defer func() {
		close(doneChan)
		p.sessions.Delete(sessionID)
	}()

	// Send Endpoint Event
	// The client will use this endpoint to send POST messages
	// Format: /message?sessionId=<sessionID>
	endpoint := fmt.Sprintf("/message?sessionId=%s", sessionID)
	// Some clients expect specific format, generic MCP one:
	fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", endpoint)
	w.(http.Flusher).Flush()

	slog.Info("SSE Client connected", "session", sessionID)
	metrics.ActiveConnections.Inc()
	defer metrics.ActiveConnections.Dec()

	// Keep connection open
	notify := r.Context().Done()
	for {
		select {
		case <-notify:
			slog.Info("SSE Client disconnected", "session", sessionID)
			return
		case msg := <-msgChan:
			// Write message as 'message' event
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", string(msg))
			w.(http.Flusher).Flush()
		}
	}
}

// HandleSSEMessage handles incoming JSON-RPC messages for an SSE session
func (p *Proxy) HandleSSEMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Strip client-supplied lineage headers before auth resolution.
	r.Header.Del("X-Owner-Subject")
	r.Header.Del("X-Act-Chain")

	// Rate Limit Check (SSE Message)
	principal := auth.FromContext(r.Context())
	apiKey := r.Header.Get("X-API-Key")
	role := p.policy.GetRole(apiKey)
	rlKey := apiKey
	if principal != nil {
		if r := principal.PrimaryRole(); r != "" {
			role = r
		}
		if principal.Subject != "" {
			rlKey = principal.Subject
		}
	}
	if !p.allowRequest(rlKey, role) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	sessionID := r.URL.Query().Get("sessionId")
	v, ok := p.sessions.Load(sessionID)
	if !ok {
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}
	sessionState := v.(SessionState)
	originalHeaders := sessionState.Headers

	// Fall back to API key captured on the SSE stream if not repeated on POST /message
	if principal == nil && apiKey == "" && originalHeaders != nil {
		apiKey = originalHeaders.Get("X-API-Key")
		role = p.policy.GetRole(apiKey)
	}

	resolvedSessionID := auth.ResolveSessionID(principal, r.Header.Get("X-Session-ID"))
	if resolvedSessionID == "" {
		resolvedSessionID = sessionID
	}
	reqAgentID := strings.TrimSpace(r.Header.Get("X-Agent-ID"))
	reqTraceID := parseTraceparent(r.Header.Get("traceparent"))

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}

	// Capture request metadata before returning 202 Accepted (never access r in goroutine)
	remoteAddr := r.RemoteAddr
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		remoteAddr = r.TLS.PeerCertificates[0].Subject.CommonName
	}
	userIdentity := remoteAddr
	authMethod := ""
	spiffeID := ""
	if principal != nil {
		if principal.Subject != "" {
			userIdentity = principal.Subject
		}
		authMethod = principal.AuthMethod
		spiffeID = principal.SPIFFEID
	}
	reqRole := role

	// 202 Accepted - processing async
	w.WriteHeader(http.StatusAccepted)
	w.Write([]byte("Accepted"))

	go func() {
		// Audit Setup
		auditRec := &audit.AuditRecord{
			Timestamp:    time.Now(),
			EventID:      uuid.New().String(),
			SessionID:    resolvedSessionID,
			AgentID:      reqAgentID,
			TraceID:      reqTraceID,
			UserIdentity: userIdentity,
			AuthMethod:   authMethod,
			SPIFFEID:     spiffeID,
			Action:       "sse_request",
			InputHash:    audit.ComputeHash(body),
			Status:       "pending",
		}

		var req JSONRPCReq
		if err := json.Unmarshal(body, &req); err != nil {
			auditRec.Status = "error_json"
			auditRec.Log()
			p.sendSessionError(sessionState, nil, -32700, "Parse error")
			return
		}

		// 1. Handle tools/list (Aggregation)
		if req.Method == "tools/list" {
			auditRec.Action = "tools/list"
			auditRec.Status = "success"
			auditRec.Log()

			resp := p.AggregateTools(req.ID, reqRole)
			b, _ := json.Marshal(resp)
			p.sendToSession(sessionState, b)
			return
		}

		// 2. Handle tools/call (Routing + RBAC + Input/Output DLP)
		if req.Method == "tools/call" || req.Method == "call_tool" {
			auditRec.Action = "tools/call"
			var params struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(req.Params, &params); err != nil {
				auditRec.Status = "error_params"
				auditRec.Log()
				p.sendSessionError(sessionState, req.ID, -32602, "Invalid params")
				return
			}
			auditRec.ToolName = params.Name

			// RBAC / Policy Enforcement (prevents unauthenticated SSE tool bypass)
			if !p.policy.AllowTool(reqRole, params.Name) {
				metrics.PolicyEvaluationsTotal.WithLabelValues("allow_tool", reqRole, "deny").Inc()
				auditRec.Status = "denied_policy"
				auditRec.Log()
				p.sendSessionError(sessionState, req.ID, -32001, "Policy denied tool: "+params.Name)
				return
			}
			metrics.PolicyEvaluationsTotal.WithLabelValues("allow_tool", reqRole, "allow").Inc()

			// Input DLP Scan (JSON-aware + race-safe)
			if sc := p.getScanner(); sc != nil {
				if valid, reason := scanner.ScanJSONArguments(sc, req.Params); !valid {
					metrics.DLPViolationsTotal.WithLabelValues("input").Inc()
					auditRec.Status = "security_block_input"
					auditRec.Log()
					p.sendSessionError(sessionState, req.ID, -32003, "Security Block: "+reason)
					return
				}
			}

			// Split upstream_tool
			parts := strings.SplitN(params.Name, "_", 2)
			if len(parts) < 2 {
				auditRec.Status = "error_namespace"
				auditRec.Log()
				p.sendSessionError(sessionState, req.ID, -32602, "Tool name must be namespaced (upstreamID_toolName)")
				return
			}
			upstreamID := parts[0]
			realToolName := parts[1]

			upstream, ok := p.getUpstream(upstreamID)
			if !ok {
				auditRec.Status = "error_upstream_not_found"
				auditRec.Log()
				p.sendSessionError(sessionState, req.ID, -32004, "Upstream not found: "+upstreamID)
				return
			}

			// Rewrite request Params to use real tool name
			var fullParams map[string]interface{}
			_ = json.Unmarshal(req.Params, &fullParams) // already checked valid json above
			fullParams["name"] = realToolName
			newParams, _ := json.Marshal(fullParams)

			req.Params = json.RawMessage(newParams)
			newBody, _ := json.Marshal(req)

			// Forward using the original SSE connection headers + verified principal/session lineage
			startTime := time.Now()
			resp, err := p.forwardWithPrincipal(context.Background(), originalHeaders, upstream, newBody, principal, resolvedSessionID)
			auditRec.Latency = time.Since(startTime).Milliseconds()
			if err != nil {
				auditRec.Status = "error_upstream"
				auditRec.Log()
				p.sendSessionError(sessionState, req.ID, -32002, "Upstream error: "+err.Error())
				return
			}
			defer resp.Body.Close()

			respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
			if readErr != nil {
				auditRec.Status = "error_read_response"
				auditRec.Log()
				p.sendSessionError(sessionState, req.ID, -32002, "Failed to read upstream response")
				return
			}
			if int64(len(respBytes)) > maxBodyBytes {
				auditRec.Status = "error_response_too_large"
				auditRec.Log()
				p.sendSessionError(sessionState, req.ID, -32002, "Upstream response exceeds maximum allowed size")
				return
			}
			// DLP: Legacy SSE cannot attach per-message X-DLP-Hits headers (headers were sent on GET /sse),
			// so always retain redaction on this transport.
			safeResp := string(respBytes)
			redacted := false
			if sc := p.getScanner(); sc != nil {
				safeResp = sc.ScanOutput(safeResp)
				redacted = safeResp != string(respBytes)
			}
			auditRec.OutputHash = audit.ComputeHash([]byte(safeResp))
			if redacted {
				auditRec.Status = "success_redacted"
			} else {
				auditRec.Status = "success"
			}
			auditRec.Log()
			p.sendToSession(sessionState, []byte(safeResp))
			return
		}

		// Default: Unknown or unsupported method in Aggregation mode
		p.sendSessionError(sessionState, req.ID, -32601, "Method not supported in aggregated mode: "+req.Method)
	}()
}

func (p *Proxy) sendToSession(state SessionState, payload []byte) {
	select {
	case state.Chan <- payload:
	case <-state.Done:
	default:
		slog.Warn("SSE session buffer full, dropping message")
	}
}

func (p *Proxy) sendSessionError(state SessionState, id any, code int, msg string) {
	resp := JSONRPCResp{
		JSONRPC: "2.0",
		Error:   &RPCError{Code: code, Message: msg},
		ID:      id,
	}
	b, _ := json.Marshal(resp)
	p.sendToSession(state, b)
}

// DrainSSESessions gracefully notifies all SSE clients before shutdown
func (p *Proxy) DrainSSESessions() {
	p.sessions.Range(func(key, value any) bool {
		state := value.(SessionState)
		ch := state.Chan
		// Send a close notification
		closeMsg := JSONRPCResp{
			JSONRPC: "2.0",
			Error:   &RPCError{Code: -32000, Message: "Server shutting down"},
		}
		b, _ := json.Marshal(closeMsg)
		select {
		case ch <- b:
		default:
			// Channel full or closed, skip
		}
		return true
	})
	slog.Info("SSE sessions drained")
}

func (p *Proxy) AggregateTools(id any, role string) JSONRPCResp {
	type ToolsListResult struct {
		Tools []cachedTool `json:"tools"`
	}
	type ToolsListResp struct {
		Result ToolsListResult `json:"result"`
		Error  *RPCError       `json:"error,omitempty"`
	}

	// Check cache first (Redis then memory)
	var cachedTools []cachedTool
	cacheValid := false

	ctx := context.Background()
	cacheKey := "tools:aggregated"

	if p.redis != nil && p.redis.Underlying() != nil {
		if val, err := p.redis.Underlying().Get(ctx, cacheKey).Result(); err == nil {
			if json.Unmarshal([]byte(val), &cachedTools) == nil {
				cacheValid = true
				slog.Debug("Tool cache hit (Redis)")
			}
		}
	} else {
		// Local memory fallback
		p.toolCacheMu.RLock()
		cacheValid = len(p.toolCache) > 0 && time.Since(p.toolCacheTime) < p.toolCacheTTL
		if cacheValid {
			cachedTools = make([]cachedTool, len(p.toolCache))
			copy(cachedTools, p.toolCache)
			slog.Debug("Tool cache hit (Memory)")
		}
		p.toolCacheMu.RUnlock()
	}

	if cacheValid {
		metrics.CacheHitsTotal.Inc()
	}

	if !cacheValid {
		metrics.CacheMissesTotal.Inc()
		// Cache miss: scatter-gather from all upstreams
		var allTools []cachedTool
		var wg sync.WaitGroup
		var mu sync.Mutex

		for _, u := range p.snapshotUpstreams() {
			wg.Add(1)
			go func(u config.UpstreamConfig) {
				defer wg.Done()
				req := JSONRPCReq{
					JSONRPC: "2.0",
					Method:  "tools/list",
					ID:      1,
				}
				body, _ := json.Marshal(req)
				// For tool aggregation, we don't have original headers per upstream
				// If AuthTypeForward is used, it will be blank, simulating a service account call.
				var emptyHeaders http.Header
				resp, err := p.forward(emptyHeaders, u, body)
				if err != nil {
					slog.Warn("Failed to list tools from upstream", "upstream", u.ID, "err", err)
					return
				}
				defer resp.Body.Close()

				b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
				var r ToolsListResp
				if err := json.Unmarshal(b, &r); err == nil && r.Error == nil {
					mu.Lock()
					for _, t := range r.Result.Tools {
						namespacedName := fmt.Sprintf("%s_%s", u.ID, t.Name)
						// Verify tool definition hash pin (anti-rug-pull)
						if p.pinner != nil {
							res := p.pinner.VerifyTool(namespacedName, t.Description, t.InputSchema)
							if !res.Allowed {
								continue
							}
						}
						t.Name = namespacedName
						allTools = append(allTools, t)
					}
					mu.Unlock()
				}
			}(u)
		}
		wg.Wait()

		// Store in cache (all tools, unfiltered)
		if p.redis != nil && p.redis.Underlying() != nil {
			if b, err := json.Marshal(allTools); err == nil {
				p.redis.Underlying().Set(ctx, cacheKey, string(b), p.toolCacheTTL)
			}
		} else {
			p.toolCacheMu.Lock()
			p.toolCache = allTools
			p.toolCacheTime = time.Now()
			p.toolCacheMu.Unlock()
		}

		cachedTools = allTools
		slog.Debug("Tool cache refreshed", "count", len(allTools))
	}

	// Filter by role (always per-request)
	var filtered []cachedTool
	for _, t := range cachedTools {
		if p.policy.AllowTool(role, t.Name) {
			filtered = append(filtered, t)
		}
	}

	return JSONRPCResp{
		JSONRPC: "2.0",
		Result: func() json.RawMessage {
			b, _ := json.Marshal(ToolsListResult{Tools: filtered})
			return json.RawMessage(b)
		}(),
		ID: id,
	}
}
