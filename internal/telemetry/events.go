package telemetry

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// ToolCallEvent is a real-time structured RBAC & MCP execution event emitted by Veilgate
// so companion engines like Taintwall can ingest live tool-call nodes/edges into their DAG.
type ToolCallEvent struct {
	EventID         string    `json:"event_id"`
	Timestamp       time.Time `json:"timestamp"`
	SessionID       string    `json:"session_id,omitempty"`
	ParentSessionID string    `json:"parent_session_id,omitempty"`
	AgentID         string    `json:"agent_id,omitempty"`
	TraceID         string    `json:"trace_id,omitempty"`
	Subject         string    `json:"principal_subject"`
	OwnerSubject    string    `json:"owner_subject,omitempty"`
	ActChain        []string  `json:"act_chain,omitempty"`
	AuthMethod      string    `json:"auth_method,omitempty"`
	SPIFFEID        string    `json:"spiffe_id,omitempty"`
	Roles           []string  `json:"roles,omitempty"`
	Scopes          []string  `json:"scopes,omitempty"`
	Upstream        string    `json:"upstream,omitempty"`
	Method          string    `json:"method"`
	Tool            string    `json:"tool,omitempty"`
	ToolHash        string    `json:"tool_hash,omitempty"`
	PolicyDecision  string    `json:"policy_decision"` // "allow" | "deny" | "dlp_block" | "pin_block"
	PolicyRuleID    string    `json:"policy_rule_id,omitempty"`
	DLPRedacted     bool      `json:"dlp_redacted,omitempty"`
	LatencyMS       int64     `json:"latency_ms"`
}

// EventBus fans out live ToolCallEvents to subscribed SSE consumers (e.g., Taintwall DAG builder)
// without ever blocking the proxy hot path.
type EventBus struct {
	mu          sync.RWMutex
	subscribers map[chan []byte]struct{}
}

func NewEventBus() *EventBus {
	return &EventBus{
		subscribers: make(map[chan []byte]struct{}),
	}
}

func (b *EventBus) Publish(ev ToolCallEvent) {
	if b == nil {
		return
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subscribers {
		select {
		case ch <- payload:
		default:
			// Slow consumer: drop rather than stalling MCP traffic
		}
	}
}

func (b *EventBus) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	b.mu.Lock()
	b.subscribers[ch] = struct{}{}
	b.mu.Unlock()

	cancel := func() {
		b.mu.Lock()
		delete(b.subscribers, ch)
		b.mu.Unlock()
	}
	return ch, cancel
}

// StreamHandler serves GET /internal/events/stream as Server-Sent Events (SSE)
// for real-time Taintwall DAG ingestion and live RBAC monitoring.
func (b *EventBus) StreamHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsubscribe := b.Subscribe()
	defer unsubscribe()

	// Send initial ready event
	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"status\":\"subscribed\"}\n\n")
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-ch:
			_, _ = fmt.Fprintf(w, "event: mcp_tool_event\ndata: %s\n\n", string(msg))
			flusher.Flush()
		}
	}
}
