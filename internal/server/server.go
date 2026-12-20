package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"log/slog"
	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
	"github.com/Askeban/veilgate-secure-gateway/internal/cache"
	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/identity"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/proxy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
	"github.com/Askeban/veilgate-secure-gateway/internal/security"
	"github.com/Askeban/veilgate-secure-gateway/internal/telemetry"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Server struct {
	cfg       *config.Config
	router    *http.ServeMux
	proxy     *proxy.Proxy
	authChain auth.Authenticator
	tracer    *telemetry.Exporter
}

func NewServer(cfg *config.Config, pol policy.Engine, sc scanner.StreamInspector, redisClient *cache.Client) *Server {
	mux := http.NewServeMux()
	p := proxy.NewProxy(cfg, pol, sc, redisClient)
	var authChain auth.Authenticator
	if c, err := auth.BuildChain(cfg.Auth, pol); err != nil {
		slog.Error("Failed to initialize auth chain, falling back to legacy API key auth", "err", err)
	} else {
		authChain = c
		p.SetAuthenticator(c)
	}
	if cfg.Auth.IdentitySigner.Enabled {
		if signer, err := auth.NewIdentitySigner(cfg.Auth.IdentitySigner); err != nil {
			slog.Error("Failed to initialize identity signer", "err", err)
		} else {
			p.SetIdentitySigner(signer)
			slog.Info("Identity signer enabled", "kid", signer.KeyID())
		}
	}
	if tp, err := security.NewToolPinner(cfg.Security.ToolPinning.Mode, cfg.Security.ToolPinning.Lockfile, cfg.Security.ToolPinning.Pins); err != nil {
		slog.Error("Failed to initialize tool pinner", "err", err)
	} else if tp.Mode() != security.PinModeOff {
		p.SetToolPinner(tp)
		slog.Info("Tool pinning enabled", "mode", tp.Mode())
	}
	tracer := telemetry.NewExporter(cfg.Telemetry.OTLPEndpoint, cfg.Telemetry.ServiceName)
	if tracer != nil {
		p.SetTracer(tracer)
		slog.Info("OTLP trace exporter enabled", "endpoint", cfg.Telemetry.OTLPEndpoint)
	}

	s := &Server{
		cfg:       cfg,
		router:    mux,
		proxy:     p,
		authChain: authChain,
		tracer:    tracer,
	}
	s.routes()

	// Start upstream health checks (every 30s)
	p.StartHealthChecks(30 * time.Second)

	return s
}

// GetProxy returns the proxy instance (for config reload wiring)
func (s *Server) GetProxy() *proxy.Proxy {
	return s.proxy
}

func (s *Server) routes() {
	// Health, liveness, and readiness probes
	s.router.HandleFunc("GET /healthz", s.healthHandler)
	s.router.HandleFunc("GET /readyz", s.healthHandler)
	s.router.HandleFunc("GET /livez", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"alive"}`))
	})

	// Metrics endpoint for Prometheus scraper
	s.router.Handle("GET /metrics", promhttp.Handler())

	// Optional Taintwall / Sidecar Role Resolution Bridge
	if s.cfg.Auth.RoleResolveEnabled && s.authChain != nil {
		slog.Info("Enabling role resolution bridge", "path", "/internal/auth/resolve")
		s.router.HandleFunc("POST /internal/auth/resolve", auth.NewRoleResolveHandler(s.authChain))
	}

	// Real-time MCP/RBAC event stream (SSE) for Taintwall DAG ingestion
	s.router.HandleFunc("GET /internal/events/stream", s.proxy.EventBus().StreamHandler)

	// MCP OAuth 2.1 Protected Resource Metadata (RFC 9728)
	if s.cfg.Auth.MCPOAuth.Enabled {
		slog.Info("Enabling MCP OAuth 2.1 Protected Resource Metadata", "resource", s.cfg.Auth.MCPOAuth.ResourceURL)
		s.router.HandleFunc("GET /.well-known/oauth-protected-resource", auth.NewPRMHandler(s.cfg.Auth.MCPOAuth))
	}

	// MCP Streamable HTTP (2025-03-26) single endpoint
	if s.cfg.Server.StreamableHTTPEnabled {
		slog.Info("Enabling MCP Streamable HTTP endpoint", "path", "/mcp")
		s.router.HandleFunc("/mcp", s.proxy.HandleStreamableHTTP)
	}

	// Direct per-upstream MCP Proxy Route (/mcp/{upstreamID})
	s.router.HandleFunc("/mcp/", s.proxy.HandleRequest)

	// Register SSE Routes if enabled
	if s.cfg.Server.SSEEnabled {
		slog.Info("Enabling SSE Routes")
		s.router.HandleFunc("GET /sse", s.proxy.HandleSSEConn)
		s.router.HandleFunc("POST /message", s.proxy.HandleSSEMessage)
	}
}

func (s *Server) healthHandler(w http.ResponseWriter, r *http.Request) {
	upstreamHealth := s.proxy.GetUpstreamHealth()

	type HealthResponse struct {
		Status    string          `json:"status"`
		Upstreams map[string]bool `json:"upstreams,omitempty"`
	}

	overall := "healthy"
	for _, healthy := range upstreamHealth {
		if !healthy {
			overall = "degraded"
			break
		}
	}

	resp := HealthResponse{
		Status:    overall,
		Upstreams: upstreamHealth,
	}

	w.Header().Set("Content-Type", "application/json")
	if overall != "healthy" {
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	json.NewEncoder(w).Encode(resp)
}

func (s *Server) Start() error {
	srv := &http.Server{
		Addr:    s.cfg.Server.Addr,
		Handler: s.router,
	}

	if s.cfg.Server.MTLS {
		tlsConfig, err := identity.LoadServerTLSConfig(
			s.cfg.Server.CertFile,
			s.cfg.Server.KeyFile,
			s.cfg.Server.CAFile,
		)
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsConfig
	}

	// Graceful shutdown
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		var err error
		if s.cfg.Server.MTLS {
			slog.Info("Starting HTTPS server (mTLS enabled)", "addr", s.cfg.Server.Addr)
			err = srv.ListenAndServeTLS("", "")
		} else {
			slog.Info("Starting HTTP server", "addr", s.cfg.Server.Addr)
			err = srv.ListenAndServe()
		}

		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("Server start failed", "error", err)
			close(done)
		}
	}()

	slog.Info("Server listening", "addr", s.cfg.Server.Addr)
	<-done
	slog.Info("Server stopping...")

	// Graceful drain & cleanup
	s.proxy.StopHealthChecks()
	s.proxy.CloseStdioClients()
	s.proxy.DrainSSESessions()
	if s.tracer != nil {
		s.tracer.Close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		return err
	}
	slog.Info("Server exited properly")
	return nil
}
