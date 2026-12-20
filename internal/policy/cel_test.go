package policy

import (
	"testing"

	"github.com/Askeban/veilgate-secure-gateway/internal/auth"
)

func TestCELEngine_RulesAndPrecedence(t *testing.T) {
	eng, err := NewCELEngineFromFile("../../policies.example.yaml")
	if err != nil {
		t.Fatalf("load policies.example.yaml: %v", err)
	}

	admin := &auth.Principal{
		Subject: "alice@corp.internal",
		Roles:   []string{"platform-admin"},
	}

	// 1. Platform admin allowed on k8s_getPods in app namespace
	dec := eng.Evaluate(EvalRequest{
		Principal: admin,
		Method:    "tools/call",
		Upstream:  "k8s",
		Tool:      "k8s_getPods",
		Arguments: map[string]any{"namespace": "payments"},
	})
	if !dec.Allow || dec.RuleID != "platform-admin-allow" {
		t.Fatalf("expected allow by platform-admin-allow, got: %+v", dec)
	}

	// 2. Explicit deny beats allow for kube-system
	decDeny := eng.Evaluate(EvalRequest{
		Principal: admin,
		Method:    "tools/call",
		Upstream:  "k8s",
		Tool:      "k8s_deletePod",
		Arguments: map[string]any{"namespace": "kube-system"},
	})
	if decDeny.Allow || decDeny.RuleID != "deny-kube-system" {
		t.Fatalf("expected deny-kube-system, got: %+v", decDeny)
	}

	// 3. SPIFFE prod agent allowed on db_queryOrders
	spiffeAgent := &auth.Principal{
		Subject:  "spiffe://corp.internal/ns/prod/sa/analytics",
		SPIFFEID: "spiffe://corp.internal/ns/prod/sa/analytics",
	}
	decSpiffe := eng.Evaluate(EvalRequest{
		Principal: spiffeAgent,
		Method:    "tools/call",
		Upstream:  "db",
		Tool:      "db_queryOrders",
	})
	if !decSpiffe.Allow || decSpiffe.RuleID != "spiffe-prod-agent" {
		t.Fatalf("expected spiffe-prod-agent allow, got: %+v", decSpiffe)
	}

	// 4. Default deny for unprivileged user
	decDefault := eng.Evaluate(EvalRequest{
		Principal: &auth.Principal{Subject: "guest"},
		Method:    "tools/call",
		Tool:      "github_deleteRepo",
	})
	if decDefault.Allow || decDefault.RuleID != "default_deny" {
		t.Fatalf("expected default_deny, got: %+v", decDefault)
	}
}

func BenchmarkCEL_Evaluate(b *testing.B) {
	eng, err := NewCELEngineFromFile("../../policies.example.yaml")
	if err != nil {
		b.Fatalf("load policies: %v", err)
	}
	req := EvalRequest{
		Principal: &auth.Principal{
			Subject: "alice@corp.internal",
			Roles:   []string{"platform-admin"},
		},
		Method:    "tools/call",
		Upstream:  "k8s",
		Tool:      "k8s_getPods",
		Arguments: map[string]any{"namespace": "payments"},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !eng.Evaluate(req).Allow {
			b.Fatal("expected allow")
		}
	}
}
