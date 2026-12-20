package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/Askeban/veilgate-secure-gateway/internal/audit"
	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
	"github.com/Askeban/veilgate-secure-gateway/internal/cache"
	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
	"github.com/Askeban/veilgate-secure-gateway/internal/security"
	"github.com/Askeban/veilgate-secure-gateway/internal/server"
)

func main() {
	configPath := flag.String("config", "config.yaml", "Path to gateway configuration YAML file")
	validateOnly := flag.Bool("validate", false, "Validate config, policy, auth, and tool pins then exit")
	verifyAuditPath := flag.String("verify-audit", "", "Verify a SHA-256 hash-chained JSONL audit log file then exit")
	flag.Parse()

	if *verifyAuditPath != "" {
		count, err := audit.VerifyAuditChain(*verifyAuditPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "AUDIT VERIFICATION FAILED: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("AUDIT CHAIN VERIFIED: %d records intact\n", count)
		return
	}

	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		slog.Error("Failed to load config", "path", *configPath, "err", err)
		os.Exit(1)
	}

	audit.InitLogger(cfg.Log.Level, cfg.Log.Format)

	polEngine, engineName, err := loadPolicyEngine(cfg)
	if err != nil {
		slog.Error("Failed to initialize policy engine", "err", err)
		os.Exit(1)
	}

	if _, err := auth.BuildChain(cfg.Auth, polEngine); err != nil {
		slog.Error("Invalid auth configuration", "err", err)
		os.Exit(1)
	}
	if _, err := security.NewToolPinner(cfg.Security.ToolPinning.Mode, cfg.Security.ToolPinning.Lockfile, cfg.Security.ToolPinning.Pins); err != nil {
		slog.Error("Invalid tool pinning configuration", "err", err)
		os.Exit(1)
	}

	if *validateOnly {
		fmt.Printf("CONFIG VALID: policy=%s upstreams=%d\n", engineName, len(cfg.Upstreams))
		return
	}

	audit.InitAuditFileWithChain(cfg.Server.Audit.FilePath, cfg.Telemetry.HashChainAudit)
	defer audit.CloseAuditFile()

	slog.Info("Starting Veilgate Secure MCP Gateway", "addr", cfg.Server.Addr, "policy_engine", engineName)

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

func loadPolicyEngine(cfg *config.Config) (policy.Engine, string, error) {
	engineType := strings.ToLower(strings.TrimSpace(cfg.Policy.Engine))
	if engineType == "" {
		engineType = strings.ToLower(strings.TrimSpace(cfg.Server.PolicyType))
	}
	switch engineType {
	case "cel":
		if cfg.Policy.RulesPath == "" {
			return nil, "", fmt.Errorf("policy.engine=cel requires policy.rules_path")
		}
		eng, err := policy.NewCELEngineFromFile(cfg.Policy.RulesPath)
		if err != nil {
			return nil, "", err
		}
		return eng, "cel", nil
	case "opa":
		if cfg.Server.OPA.ServerURL == "" {
			return nil, "", fmt.Errorf("policy_type=opa requires server.opa.server_url")
		}
		return policy.NewOPAPolicy(cfg.Server.OPA.ServerURL), "opa", nil
	default:
		policyPath := cfg.Server.PolicyPath
		if policyPath == "" {
			policyPath = "policy.json"
		}
		localPol, err := policy.NewLocalPolicy(policyPath)
		if err != nil {
			return nil, "", err
		}
		return localPol, "local", nil
	}
}
