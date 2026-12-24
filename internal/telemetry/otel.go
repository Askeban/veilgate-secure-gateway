package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Span captures an MCP gateway trace span exported via OTLP/HTTP JSON.
type Span struct {
	TraceID    string
	SpanID     string
	Name       string
	StartTime  time.Time
	EndTime    time.Time
	StatusOK   bool
	Attributes map[string]string
}

// Exporter asynchronously ships spans to an OTLP/HTTP JSON collector endpoint.
type Exporter struct {
	endpoint    string
	serviceName string
	client      *http.Client
	ch          chan Span
	done        chan struct{}
	closeOnce   sync.Once
}

func NewExporter(endpoint, serviceName string) *Exporter {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return nil
	}
	if strings.TrimSpace(serviceName) == "" {
		serviceName = "veilgate-secure-gateway"
	}
	e := &Exporter{
		endpoint:    ep,
		serviceName: serviceName,
		client:      &http.Client{Timeout: 5 * time.Second},
		ch:          make(chan Span, 1024),
		done:        make(chan struct{}),
	}
	go e.worker()
	return e
}

// Record enqueues a span without blocking the hot path.
func (e *Exporter) Record(s Span) {
	if e == nil {
		return
	}
	if s.TraceID == "" {
		s.TraceID = randomHex(16)
	}
	if s.SpanID == "" {
		s.SpanID = randomHex(8)
	}
	select {
	case e.ch <- s:
	default:
		// Drop rather than stalling MCP request latency
	}
}

// Close flushes queued spans and stops the background worker.
func (e *Exporter) Close() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() {
		close(e.ch)
		<-e.done
	})
}

func (e *Exporter) worker() {
	defer close(e.done)
	for s := range e.ch {
		e.send(s)
	}
}

func (e *Exporter) send(s Span) {
	attrs := make([]map[string]any, 0, len(s.Attributes))
	for k, v := range s.Attributes {
		if v == "" {
			continue
		}
		attrs = append(attrs, map[string]any{
			"key":   k,
			"value": map[string]string{"stringValue": v},
		})
	}

	statusCode := 1 // STATUS_CODE_OK
	if !s.StatusOK {
		statusCode = 2 // STATUS_CODE_ERROR
	}

	payload := map[string]any{
		"resourceSpans": []map[string]any{{
			"resource": map[string]any{
				"attributes": []map[string]any{{
					"key":   "service.name",
					"value": map[string]string{"stringValue": e.serviceName},
				}},
			},
			"scopeSpans": []map[string]any{{
				"scope": map[string]any{"name": "veilgate.mcp"},
				"spans": []map[string]any{{
					"traceId":           s.TraceID,
					"spanId":            s.SpanID,
					"name":              s.Name,
					"kind":              2, // SPAN_KIND_SERVER
					"startTimeUnixNano": s.StartTime.UnixNano(),
					"endTimeUnixNano":   s.EndTime.UnixNano(),
					"attributes":        attrs,
					"status":            map[string]int{"code": statusCode},
				}},
			}},
		}},
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		slog.Debug("OTLP span export failed", "err", err)
		return
	}
	_ = resp.Body.Close()
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
