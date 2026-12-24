package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/audit"
	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/metrics"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
	"github.com/Askeban/veilgate-secure-gateway/internal/telemetry"

	"github.com/google/uuid"
)

const (
	mcpProtocolVersionDefault = "2025-03-26"
	mcpSessionHeader          = "Mcp-Session-Id"
)

// propagatedHeaders lists Taintwall & MCP correlation headers forwarded across hops.
var propagatedHeaders = []string{
	"X-Agent-ID",
	"X-Session-ID",
	"X-Parent-Session-ID",
	"traceparent",
	"Mcp-Session-Id",
	"MCP-Protocol-Version",
}

type streamableSession struct {
	ID        string
	Principal *auth.Principal
	CreatedAt time.Time
}

// HandleStreamableHTTP implements the MCP Streamable HTTP transport (2025-03-26)
// on a single /mcp endpoint supporting POST (JSON-RPC) and DELETE (session termination).
func (p *Proxy) HandleStreamableHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodDelete:
		sid := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
		if sid != "" {
			p.mcpSessions.Delete(sid)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
		// Handled below
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 1. Authenticate caller (Taintwall gw_tok, SPIFFE X.509/JWT-SVID, OIDC JWT, mTLS, API Key)
	principal, authErr := p.authenticateRequest(r)
	if authErr != nil && !errors.Is(authErr, auth.ErrNotApplicable) {
		auth.WriteUnauthorizedChallenge(w, p.authCfg.MCPOAuth, "Unauthorized: "+authErr.Error())
		return
	}
	if principal == nil && p.authCfg.RequireAuth {
		auth.WriteUnauthorizedChallenge(w, p.authCfg.MCPOAuth, "Unauthorized: credentials required")
		return
	}

	// 2. Rate Limit Check
	rlKey := r.RemoteAddr
	rlRole := ""
	if principal != nil {
		rlKey = principal.Subject
		rlRole = principal.PrimaryRole()
	}
	if !p.allowRequest(rlKey, rlRole) {
		metrics.RateLimitsExceededTotal.WithLabelValues(rlRole).Inc()
		metrics.HTTPRequestsTotal.WithLabelValues("POST", "429", "mcp").Inc()
		w.WriteHeader(http.StatusTooManyRequests)
		p.writeRPCError(w, nil, -32005, "Rate limit exceeded")
		return
	}

	// 3. Read bounded body
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}

	var req JSONRPCReq
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		p.writeRPCError(w, nil, -32700, "Parse error")
		return
	}

	// 4. Build correlated audit record (Taintwall-compatible fields)
	requestID := r.Header.Get("X-Request-ID")
	if requestID == "" {
		requestID = uuid.New().String()
	}
	w.Header().Set("X-Request-ID", requestID)

	// Strip any client-supplied lineage headers before auth verification.
	r.Header.Del("X-Owner-Subject")
	r.Header.Del("X-Act-Chain")

	// Deterministic unspoofable precedence: verified token sid > X-Session-ID > Mcp-Session-Id.
	sessionID := auth.ResolveSessionID(principal, r.Header.Get("X-Session-ID"))
	if sessionID == "" {
		sessionID = strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	}

	auditRec := &audit.AuditRecord{
		Timestamp:    time.Now(),
		EventID:      uuid.New().String(),
		RequestID:    requestID,
		SessionID:    sessionID,
		AgentID:      strings.TrimSpace(r.Header.Get("X-Agent-ID")),
		TraceID:      parseTraceparent(r.Header.Get("traceparent")),
		UserIdentity: r.RemoteAddr,
		Action:       req.Method,
		InputHash:    audit.ComputeHash(bodyBytes),
		Status:       "pending",
	}
	if principal != nil {
		auditRec.UserIdentity = principal.Subject
		auditRec.AuthMethod = principal.AuthMethod
		auditRec.SPIFFEID = principal.SPIFFEID
	}

	// 5. Handle JSON-RPC notifications (no id) -> 202 Accepted
	if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
		auditRec.Status = "accepted"
		auditRec.Log()
		w.WriteHeader(http.StatusAccepted)
		return
	}

	// 6. Handle MCP lifecycle methods
	switch req.Method {
	case "initialize":
		newSID := sessionID
		if newSID == "" {
			newSID = uuid.New().String()
		}
		p.mcpSessions.Store(newSID, streamableSession{
			ID:        newSID,
			Principal: principal,
			CreatedAt: time.Now(),
		})
		protoVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
		if protoVer == "" {
			protoVer = mcpProtocolVersionDefault
		}
		w.Header().Set(mcpSessionHeader, newSID)
		w.Header().Set("MCP-Protocol-Version", protoVer)
		w.Header().Set("Content-Type", "application/json")

		result, _ := json.Marshal(map[string]any{
			"protocolVersion": protoVer,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{},
				"prompts":   map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    "veilgate-secure-gateway",
				"version": "0.2.0",
			},
		})
		auditRec.SessionID = newSID
		auditRec.Status = "success"
		auditRec.Log()
		_ = json.NewEncoder(w).Encode(JSONRPCResp{
			JSONRPC: "2.0",
			Result:  result,
			ID:      req.ID,
		})
		return

	case "ping":
		w.Header().Set("Content-Type", "application/json")
		auditRec.Status = "success"
		auditRec.Log()
		_ = json.NewEncoder(w).Encode(JSONRPCResp{
			JSONRPC: "2.0",
			Result:  json.RawMessage(`{}`),
			ID:      req.ID,
		})
		return

	case "tools/list":
		resp := p.AggregateToolsForPrincipal(req.ID, principal)
		auditRec.Status = "success"
		auditRec.Log()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return

	case "tools/call", "call_tool":
		p.handleStreamableToolCall(w, r, req, principal, auditRec)
		return

	default:
		auditRec.Status = "method_not_found"
		auditRec.Log()
		p.writeRPCError(w, req.ID, -32601, "Method not supported: "+req.Method)
		return
	}
}

func (p *Proxy) handleStreamableToolCall(w http.ResponseWriter, r *http.Request, req JSONRPCReq, principal *auth.Principal, auditRec *audit.AuditRecord) {
	spanStart := time.Now()
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		auditRec.Status = "error_params"
		auditRec.Log()
		p.writeRPCError(w, req.ID, -32602, "Invalid params: missing tool name")
		return
	}
	auditRec.ToolName = params.Name

	// Split namespace early so upstream is available to CEL policy & OTLP spans
	parts := strings.SplitN(params.Name, "_", 2)
	upstreamID := ""
	realToolName := ""
	if len(parts) == 2 {
		upstreamID = parts[0]
		realToolName = parts[1]
	}

	// Tool Pinning (Anti-Rug-Pull) Enforcement
	if p.pinner != nil {
		if blocked, reason := p.pinner.IsBlocked(params.Name); blocked {
			auditRec.Status = "denied_tool_pin_" + reason
			auditRec.Log()
			p.recordSpan(spanStart, auditRec, upstreamID, false)
			p.publishToolEvent(auditRec, principal, upstreamID, "pin_block", false)
			p.writeRPCError(w, req.ID, -32006, "Tool pin violation ("+reason+"): "+params.Name)
			return
		}
	}

	// Rich CEL / Policy Enforcement across principal + MCP tool + arguments
	decision := p.evaluatePolicy(policy.EvalRequest{
		Principal: principal,
		Method:    req.Method,
		Upstream:  upstreamID,
		Tool:      params.Name,
		Arguments: params.Arguments,
	})
	auditRec.PolicyRuleID = decision.RuleID
	if !decision.Allow {
		roleLabel := ""
		if principal != nil {
			roleLabel = principal.PrimaryRole()
		}
		metrics.PolicyEvaluationsTotal.WithLabelValues("allow_tool", roleLabel, "deny").Inc()
		auditRec.Status = "denied_policy"
		auditRec.Log()
		p.recordSpan(spanStart, auditRec, upstreamID, false)
		p.publishToolEvent(auditRec, principal, upstreamID, "deny", false)
		p.writeRPCError(w, req.ID, -32001, "Policy denied tool: "+params.Name)
		return
	}

	// JSON-Aware Input DLP Scan (race-safe scanner snapshot)
	if sc := p.getScanner(); sc != nil {
		if valid, reason := scanner.ScanJSONArguments(sc, req.Params); !valid {
			metrics.DLPViolationsTotal.WithLabelValues("input").Inc()
			auditRec.Status = "security_block_input"
			auditRec.Log()
			p.recordSpan(spanStart, auditRec, upstreamID, false)
			p.publishToolEvent(auditRec, principal, upstreamID, "dlp_block", false)
			p.writeRPCError(w, req.ID, -32003, "Security Block: "+reason)
			return
		}
	}

	if len(parts) < 2 {
		auditRec.Status = "error_namespace"
		auditRec.Log()
		p.writeRPCError(w, req.ID, -32602, "Tool name must be namespaced (upstreamID_toolName)")
		return
	}

	upstreamCfg, ok := p.getUpstream(upstreamID)
	if !ok {
		auditRec.Status = "error_upstream_not_found"
		auditRec.Log()
		p.writeRPCError(w, req.ID, -32004, "Upstream not found: "+upstreamID)
		return
	}

	var fullParams map[string]any
	_ = json.Unmarshal(req.Params, &fullParams)
	fullParams["name"] = realToolName
	newParams, _ := json.Marshal(fullParams)
	req.Params = json.RawMessage(newParams)
	newBody, _ := json.Marshal(req)

	startTime := time.Now()
	resp, err := p.forwardWithPrincipal(r.Context(), r.Header, upstreamCfg, newBody, principal, auditRec.SessionID)
	auditRec.Latency = time.Since(startTime).Milliseconds()
	if err != nil {
		auditRec.Status = "error_upstream"
		auditRec.Log()
		p.recordSpan(spanStart, auditRec, upstreamID, false)
		p.writeRPCError(w, req.ID, -32002, "Upstream error: "+err.Error())
		return
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		auditRec.Status = "error_read_response"
		auditRec.Log()
		p.recordSpan(spanStart, auditRec, upstreamID, false)
		p.writeRPCError(w, req.ID, -32002, "Failed to read upstream response")
		return
	}
	if int64(len(respBytes)) > maxBodyBytes {
		auditRec.Status = "error_response_too_large"
		auditRec.Log()
		p.recordSpan(spanStart, auditRec, upstreamID, false)
		p.writeRPCError(w, req.ID, -32002, "Upstream response exceeds maximum allowed size")
		return
	}

	safeResp, redacted, dlpHits := p.scanOutputWithPolicy(string(respBytes))
	auditRec.OutputHash = audit.ComputeHash([]byte(safeResp))
	if redacted {
		auditRec.Status = "success_redacted"
	} else if len(dlpHits) > 0 {
		auditRec.Status = "success_annotated"
	} else {
		auditRec.Status = "success"
	}
	auditRec.Log()
	p.recordSpan(spanStart, auditRec, upstreamID, true)
	p.publishToolEvent(auditRec, principal, upstreamID, "allow", redacted)

	stripDLPHeaders(w.Header())
	if len(dlpHits) > 0 {
		w.Header().Set("X-DLP-Hits", strings.Join(dlpHits, ","))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write([]byte(safeResp))
}

func (p *Proxy) publishToolEvent(rec *audit.AuditRecord, principal *auth.Principal, upstreamID, decision string, redacted bool) {
	if p.eventBus == nil || rec == nil {
		return
	}
	ev := telemetry.ToolCallEvent{
		EventID:        rec.EventID,
		Timestamp:      rec.Timestamp,
		SessionID:      rec.SessionID,
		AgentID:        rec.AgentID,
		TraceID:        rec.TraceID,
		Subject:        rec.UserIdentity,
		AuthMethod:     rec.AuthMethod,
		SPIFFEID:       rec.SPIFFEID,
		Upstream:       upstreamID,
		Method:         rec.Action,
		Tool:           rec.ToolName,
		PolicyDecision: decision,
		PolicyRuleID:   rec.PolicyRuleID,
		DLPRedacted:    redacted,
		LatencyMS:      rec.Latency,
	}
	if principal != nil {
		ev.ParentSessionID = principal.ParentSessionID
		ev.OwnerSubject = principal.OwnerSubject
		if len(principal.ActChain) > 0 {
			ev.ActChain = append([]string(nil), principal.ActChain...)
		}
		ev.Roles = principal.Roles
		ev.Scopes = principal.Scopes
	}
	p.eventBus.Publish(ev)
}

func (p *Proxy) evaluatePolicy(req policy.EvalRequest) policy.Decision {
	if eval, ok := p.policy.(policy.Evaluator); ok {
		return eval.Evaluate(req)
	}
	if p.allowToolForPrincipal(req.Principal, req.Tool) {
		return policy.Decision{Allow: true, RuleID: "legacy_allow"}
	}
	return policy.Decision{Allow: false, RuleID: "legacy_deny"}
}

func (p *Proxy) recordSpan(start time.Time, rec *audit.AuditRecord, upstreamID string, ok bool) {
	if p.tracer == nil || rec == nil {
		return
	}
	p.tracer.Record(telemetry.Span{
		TraceID:   rec.TraceID,
		Name:      "mcp." + rec.Action,
		StartTime: start,
		EndTime:   time.Now(),
		StatusOK:  ok,
		Attributes: map[string]string{
			"mcp.method":            rec.Action,
			"mcp.tool":              rec.ToolName,
			"mcp.upstream":          upstreamID,
			"principal.subject":     rec.UserIdentity,
			"principal.auth_method": rec.AuthMethod,
			"principal.spiffe_id":   rec.SPIFFEID,
			"policy.rule_id":        rec.PolicyRuleID,
			"session.id":            rec.SessionID,
			"agent.id":              rec.AgentID,
			"audit.status":          rec.Status,
		},
	})
}

func (p *Proxy) authenticateRequest(r *http.Request) (*auth.Principal, error) {
	if p.authChain != nil {
		return p.authChain.Authenticate(r.Context(), r)
	}
	// Legacy fallback when Proxy is constructed without an AuthChain
	apiKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if apiKey != "" {
		if role := p.policy.GetRole(apiKey); role != "" {
			return &auth.Principal{
				Subject:    "apikey:" + role,
				AuthMethod: "api_key",
				Roles:      []string{role},
			}, nil
		}
	}
	return nil, auth.ErrNotApplicable
}

func (p *Proxy) allowToolForPrincipal(principal *auth.Principal, tool string) bool {
	if principal == nil || len(principal.Roles) == 0 {
		return p.policy.AllowTool("", tool)
	}
	for _, role := range principal.Roles {
		if p.policy.AllowTool(role, tool) {
			return true
		}
	}
	return false
}

// AggregateToolsForPrincipal filters aggregated tools across all roles held by principal.
func (p *Proxy) AggregateToolsForPrincipal(id any, principal *auth.Principal) JSONRPCResp {
	if principal == nil || len(principal.Roles) <= 1 {
		role := ""
		if principal != nil {
			role = principal.PrimaryRole()
		}
		return p.AggregateTools(id, role)
	}

	// Deduplicate tools allowed by any role in principal.Roles
	type toolsListResult struct {
		Tools []cachedTool `json:"tools"`
	}
	seen := make(map[string]bool)
	var combined []cachedTool
	for _, role := range principal.Roles {
		resp := p.AggregateTools(id, role)
		var res toolsListResult
		if err := json.Unmarshal(resp.Result, &res); err != nil {
			continue
		}
		for _, t := range res.Tools {
			if !seen[t.Name] {
				seen[t.Name] = true
				combined = append(combined, t)
			}
		}
	}
	b, _ := json.Marshal(toolsListResult{Tools: combined})
	return JSONRPCResp{
		JSONRPC: "2.0",
		Result:  json.RawMessage(b),
		ID:      id,
	}
}

func parseTraceparent(header string) string {
	parts := strings.Split(strings.TrimSpace(header), "-")
	if len(parts) == 4 && len(parts[1]) == 32 {
		return strings.ToLower(parts[1])
	}
	return ""
}

// copyPropagatedHeaders forwards Taintwall & MCP correlation headers to upstream requests.
func copyPropagatedHeaders(src http.Header, dst http.Header) {
	if src == nil || dst == nil {
		return
	}
	for _, h := range propagatedHeaders {
		if v := strings.TrimSpace(src.Get(h)); v != "" {
			dst.Set(h, v)
		}
	}
}

// forwardWithContext forwards a JSON-RPC payload with context cancellation,
// transport-aware URL construction, and Taintwall/MCP header propagation.
func (p *Proxy) forwardWithContext(ctx context.Context, originalHeaders http.Header, u config.UpstreamConfig, body []byte) (*http.Response, error) {
	return p.forwardWithPrincipal(ctx, originalHeaders, u, body, nil, "")
}

func (p *Proxy) forwardWithPrincipal(ctx context.Context, originalHeaders http.Header, u config.UpstreamConfig, body []byte, principal *auth.Principal, sessionID string) (*http.Response, error) {
	// Inline local stdio MCP server transport (no separate cmd/adapter needed)
	if u.Transport == config.TransportStdio {
		sc, ok := p.getStdioClient(u.ID)
		if !ok {
			return nil, fmt.Errorf("stdio client not initialized for upstream %q", u.ID)
		}
		respBytes, err := sc.Exchange(ctx, body)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(string(respBytes))),
		}, nil
	}

	targetURL := strings.TrimRight(u.BaseURL, "/")
	if u.Transport != config.TransportStreamableHTTP {
		targetURL += "/message"
	}

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json, text/event-stream")

	copyPropagatedHeaders(originalHeaders, upReq.Header)
	// Enforce verified lineage headers upstream (never leak spoofed client X-Session-ID / X-Parent-Session-ID).
	upReq.Header.Del("X-Owner-Subject")
	upReq.Header.Del("X-Act-Chain")
	if sessionID != "" {
		upReq.Header.Set("X-Session-ID", sessionID)
	}
	if principal != nil && principal.ParentSessionID != "" {
		upReq.Header.Set("X-Parent-Session-ID", principal.ParentSessionID)
	} else if principal != nil && principal.SessionID != "" {
		upReq.Header.Del("X-Parent-Session-ID")
	}
	p.injectAuthWithPrincipal(ctx, originalHeaders, upReq, u, principal, sessionID)

	client := p.getClient(u.ID)
	var resp *http.Response
	cb, ok := p.getBreaker(u.ID)
	if !ok {
		return client.Do(upReq)
	}

	_, cbErr := cb.Execute(func() (interface{}, error) {
		var err error
		resp, err = client.Do(upReq)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 500 {
			return nil, fmt.Errorf("upstream 5xx: %d", resp.StatusCode)
		}
		return nil, nil
	})

	if cbErr != nil {
		if strings.Contains(cbErr.Error(), "circuit breaker is open") {
			metrics.CircuitBreakerTripsTotal.WithLabelValues(u.ID).Inc()
		}
		if resp != nil {
			return resp, nil
		}
		return nil, cbErr
	}

	return resp, nil
}
