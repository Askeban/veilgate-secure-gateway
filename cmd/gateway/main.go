package main

import (
	"flag"
	"log/slog"
	"os"

	"secure-mcp-gateway/internal/audit"
	"secure-mcp-gateway/internal/cache"
	"secure-mcp-gateway/internal/config"
	"secure-mcp-gateway/internal/policy"
	"secure-mcp-gateway/internal/scanner"
	"secure-mcp-gateway/internal/server"
)

func main() {
	configPath := flag.String("config", "config.yaml", "Path to gateway configuration YAML file")
	flag.Parse()

	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		slog.Error("Failed to load config", "path", *configPath, "err", err)
		os.Exit(1)
	}

	audit.InitLogger(cfg.Log.Level, cfg.Log.Format)
	audit.InitAuditFile(cfg.Server.Audit.FilePath)
	defer audit.CloseAuditFile()

	slog.Info("Starting Veilgate Secure MCP Gateway", "addr", cfg.Server.Addr, "policy_type", cfg.Server.PolicyType)

	var polEngine policy.Engine
	switch cfg.Server.PolicyType {
	case "opa":
		if cfg.Server.OPA.ServerURL == "" {
			slog.Error("OPA policy_type selected but server.opa.server_url is empty")
			os.Exit(1)
		}
		polEngine = policy.NewOPAPolicy(cfg.Server.OPA.ServerURL)
		slog.Info("Using OPA policy engine", "url", cfg.Server.OPA.ServerURL)
	default:
		policyPath := cfg.Server.PolicyPath
		if policyPath == "" {
			policyPath = "policy.json"
		}
		localPol, err := policy.NewLocalPolicy(policyPath)
		if err != nil {
			slog.Error("Failed to load local policy", "path", policyPath, "err", err)
			os.Exit(1)
		}
		polEngine = localPol
		slog.Info("Using local JSON policy engine", "path", policyPath)
	}

	scanEngine := scanner.NewTokenScannerFromRules(cfg.Server.DLPRulesPath)
	redisClient := cache.NewClient(cfg.Server.Redis)

	srv := server.NewServer(cfg, polEngine, scanEngine, redisClient)

	config.WatchConfig(*configPath, func(newCfg *config.Config) {
		srv.GetProxy().ReloadConfig(newCfg)
	})

	if err := srv.Start(); err != nil {
		slog.Error("Gateway server exited with error", "err", err)
		os.Exit(1)
	}
}
