package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"cel.dev/cel-go/cel"
	"gopkg.in/yaml.v3"

	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
)

// EvalRequest is the rich context evaluated by CEL/OPA/Local policy engines.
type EvalRequest struct {
	Principal *auth.Principal
	Method    string         // "tools/list", "tools/call", "resources/read", "prompts/get"
	Upstream  string         // e.g. "github"
	Tool      string         // e.g. "github_create_issue"
	Resource  string         // e.g. "file:///repo/README.md"
	Arguments map[string]any // parsed JSON arguments
}

// Decision represents an auditable authorization verdict.
type Decision struct {
	Allow  bool
	RuleID string
	Reason string
}

// Evaluator is the rich policy evaluation interface implemented by CELEngine.
type Evaluator interface {
	Evaluate(req EvalRequest) Decision
}

// CELRuleFile is the YAML/JSON structure for CEL authorization policies.
type CELRuleFile struct {
	DefaultEffect string    `yaml:"default_effect" json:"default_effect"` // "deny" (default) | "allow"
	Policies      []CELRule `yaml:"policies" json:"policies"`
}

// CELRule defines a single authorization rule.
type CELRule struct {
	ID     string       `yaml:"id" json:"id"`
	Effect string       `yaml:"effect" json:"effect"` // "allow" | "deny"
	Match  CELRuleMatch `yaml:"match" json:"match"`
	When   string       `yaml:"when" json:"when"` // optional CEL boolean expression
}

type CELRuleMatch struct {
	Methods   []string `yaml:"methods" json:"methods"`
	Tools     []string `yaml:"tools" json:"tools"`
	Upstreams []string `yaml:"upstreams" json:"upstreams"`
}

type compiledCELRule struct {
	rule CELRule
	prg  cel.Program
}

// CELEngine evaluates MCP authorization rules in-process using cel-go (<100µs).
// Implements both Evaluator and the legacy Engine interface.
type CELEngine struct {
	defaultAllow bool
	denyRules    []compiledCELRule
	allowRules   []compiledCELRule
	apiKeyRoles  map[string]string // optional fallback for X-API-Key
}

func NewCELEngineFromFile(path string) (*CELEngine, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CEL policy file %q: %w", path, err)
	}
	var rf CELRuleFile
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(raw, &rf); err != nil {
			return nil, fmt.Errorf("parse JSON CEL policy: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(raw, &rf); err != nil {
			return nil, fmt.Errorf("parse YAML CEL policy: %w", err)
		}
	}
	return NewCELEngine(rf)
}

func NewCELEngine(rf CELRuleFile) (*CELEngine, error) {
	env, err := cel.NewEnv(
		cel.Variable("principal", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("mcp", cel.MapType(cel.StringType, cel.DynType)),
	)
	if err != nil {
		return nil, fmt.Errorf("init CEL env: %w", err)
	}

	eng := &CELEngine{
		defaultAllow: strings.EqualFold(rf.DefaultEffect, "allow"),
		apiKeyRoles:  make(map[string]string),
	}

	for i, r := range rf.Policies {
		if r.ID == "" {
			r.ID = fmt.Sprintf("rule_%d", i+1)
		}
		eff := strings.ToLower(strings.TrimSpace(r.Effect))
		if eff != "allow" && eff != "deny" {
			return nil, fmt.Errorf("policy %q: invalid effect %q (must be allow or deny)", r.ID, r.Effect)
		}
		var prg cel.Program
		if strings.TrimSpace(r.When) != "" {
			ast, iss := env.Compile(r.When)
			if iss != nil && iss.Err() != nil {
				return nil, fmt.Errorf("policy %q CEL compile error: %w", r.ID, iss.Err())
			}
			if ast.OutputType() != cel.BoolType {
				return nil, fmt.Errorf("policy %q CEL expression must return bool, got %v", r.ID, ast.OutputType())
			}
			prg, err = env.Program(ast, cel.CostLimit(1000))
			if err != nil {
				return nil, fmt.Errorf("policy %q CEL program error: %w", r.ID, err)
			}
		}
		compiled := compiledCELRule{rule: r, prg: prg}
		if eff == "deny" {
			eng.denyRules = append(eng.denyRules, compiled)
		} else {
			eng.allowRules = append(eng.allowRules, compiled)
		}
	}
	return eng, nil
}

// Evaluate checks deny rules first (explicit deny always wins), then allow rules,
// falling back to default_effect (fail-closed deny by default).
func (e *CELEngine) Evaluate(req EvalRequest) Decision {
	vars := buildCELVars(req)

	for _, cr := range e.denyRules {
		if matchesRule(cr.rule.Match, req) && evalProgram(cr.prg, vars) {
			return Decision{
				Allow:  false,
				RuleID: cr.rule.ID,
				Reason: "denied by CEL policy " + cr.rule.ID,
			}
		}
	}

	for _, cr := range e.allowRules {
		if matchesRule(cr.rule.Match, req) && evalProgram(cr.prg, vars) {
			return Decision{
				Allow:  true,
				RuleID: cr.rule.ID,
				Reason: "allowed by CEL policy " + cr.rule.ID,
			}
		}
	}

	if e.defaultAllow {
		return Decision{Allow: true, RuleID: "default_allow", Reason: "default allow"}
	}
	return Decision{Allow: false, RuleID: "default_deny", Reason: "no matching CEL allow rule"}
}

// Legacy Engine compatibility methods:
func (e *CELEngine) AllowTool(role, tool string) bool {
	var roles []string
	if role != "" {
		roles = []string{role}
	}
	return e.Evaluate(EvalRequest{
		Principal: &auth.Principal{Roles: roles},
		Method:    "tools/call",
		Tool:      tool,
	}).Allow
}

func (e *CELEngine) AllowFunction(role, function string) bool {
	var roles []string
	if role != "" {
		roles = []string{role}
	}
	return e.Evaluate(EvalRequest{
		Principal: &auth.Principal{Roles: roles},
		Method:    function,
		Tool:      function,
	}).Allow
}

func (e *CELEngine) GetRole(apiKey string) string {
	return e.apiKeyRoles[apiKey]
}

func buildCELVars(req EvalRequest) map[string]any {
	pMap := map[string]any{
		"subject":      "",
		"auth_method":  "",
		"issuer":       "",
		"spiffe_id":    "",
		"trust_domain": "",
		"roles":        []string{},
		"scopes":       []string{},
		"claims":       map[string]any{},
	}
	if req.Principal != nil {
		pMap["subject"] = req.Principal.Subject
		pMap["auth_method"] = req.Principal.AuthMethod
		pMap["issuer"] = req.Principal.Issuer
		pMap["spiffe_id"] = req.Principal.SPIFFEID
		pMap["trust_domain"] = req.Principal.TrustDomain
		if req.Principal.Roles != nil {
			pMap["roles"] = req.Principal.Roles
		}
		if req.Principal.Scopes != nil {
			pMap["scopes"] = req.Principal.Scopes
		}
		if req.Principal.Claims != nil {
			pMap["claims"] = req.Principal.Claims
		}
	}

	args := req.Arguments
	if args == nil {
		args = map[string]any{}
	}
	mMap := map[string]any{
		"method":    req.Method,
		"upstream":  req.Upstream,
		"tool":      req.Tool,
		"resource":  req.Resource,
		"arguments": args,
	}
	return map[string]any{
		"principal": pMap,
		"mcp":       mMap,
	}
}

func evalProgram(prg cel.Program, vars map[string]any) bool {
	if prg == nil {
		return true
	}
	out, _, err := prg.Eval(vars)
	if err != nil {
		// Fail-closed on runtime CEL evaluation error (e.g. missing field or cost limit)
		return false
	}
	b, ok := out.Value().(bool)
	return ok && b
}

func matchesRule(m CELRuleMatch, req EvalRequest) bool {
	if len(m.Methods) > 0 && !matchesAnyGlob(m.Methods, req.Method) {
		return false
	}
	if len(m.Tools) > 0 && !matchesAnyGlob(m.Tools, req.Tool) {
		return false
	}
	if len(m.Upstreams) > 0 && !matchesAnyGlob(m.Upstreams, req.Upstream) {
		return false
	}
	return true
}

func matchesAnyGlob(patterns []string, value string) bool {
	for _, pat := range patterns {
		if globMatch(pat, value) {
			return true
		}
	}
	return false
}

// globMatch supports '*' wildcards (prefix, suffix, middle, or standalone).
func globMatch(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return strings.EqualFold(pattern, s)
	}
	lowerS := strings.ToLower(s)
	idx := 0
	for i, part := range parts {
		lp := strings.ToLower(part)
		if lp == "" {
			continue
		}
		pos := strings.Index(lowerS[idx:], lp)
		if pos < 0 {
			return false
		}
		if i == 0 && pos != 0 {
			return false
		}
		idx += pos + len(lp)
	}
	if last := strings.ToLower(parts[len(parts)-1]); last != "" {
		return strings.HasSuffix(lowerS, last)
	}
	return true
}
