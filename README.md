# Veilgate — Zero-Trust Enterprise MCP Gateway in One Go Binary

[![Release](https://img.shields.io/badge/release-v0.2.0-0ea5e9)](https://github.com/Askeban/veilgate-secure-gateway/releases/tag/v0.2.0)
[![License](https://img.shields.io/badge/license-Apache_2.0-10b981)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.24+-00add8)](go.mod)
[![Throughput](https://img.shields.io/badge/throughput-11%2C267_RPS-10b981)](#verified-performance--security-proof)
[![CEL Policy](https://img.shields.io/badge/CEL_RBAC-1.1µs%2Feval-0ea5e9)](#verified-performance--security-proof)

**Put OIDC/OAuth 2.1, SPIFFE/SPIRE mTLS, `<2µs` CEL RBAC, RFC 8693 token exchange, and tool rug-pull pinning in front of every MCP server — `Streamable HTTP`, `SSE`, and inline `stdio`.**

One static Go binary in your VPC or Kubernetes cluster. Pass enterprise IAM & AppSec review for MCP in 15 minutes with zero changes to your MCP servers.

![Veilgate Zero-Trust MCP Gateway Architecture](docs/assets/veilgate-architecture.svg)

---

## Why Veilgate?

MCP was designed for local developer laptops, not multi-tenant enterprise production. When teams try to ship MCP agents past InfoSec review, three blockers hit immediately:

1. **No Enterprise Identity or Least-Privilege Auth:** Raw MCP servers rely on broad static API keys with no OIDC, no SPIFFE workload identity, and no per-tool RBAC.
2. **Silent Tool Rug Pulls:** A compromised or silently updated upstream MCP server can mutate tool descriptions or schemas mid-session to hijack agent behavior unless every tool schema is cryptographically pinned.
3. **Transport Sprawl (`HTTP` + `SSE` + `stdio`):** Enterprises run a mix of remote SaaS MCP servers, legacy SSE endpoints, and local `stdio` subprocesses — Veilgate unifies all three behind one audited, zero-trust gateway.

### Use Veilgate If...
- You need **OIDC / OAuth 2.1** (including RFC 9728 Protected Resource Metadata for Claude Desktop, Cursor, and VS Code) and **per-tool CEL RBAC** in front of MCP servers.
- Your platform enforces zero-trust workload identity (**SPIFFE / SPIRE X.509-SVID mTLS** & **JWT-SVID**) or **RFC 8693** downstream token exchange.
- You need to expose local **`stdio` MCP servers** safely behind enterprise IAM and SHA-256 tool pinning without rewriting them.
- *Not for:* Multi-turn prompt-injection taint tracking (use [**Taintwall**](https://github.com/Askeban/taintwall)) or LLM model cost routing (use [**LLM Router**](https://github.com/Askeban/llm-router-go)).

---

## How It Works

```text
[ MCP Clients / AI Agents (Claude, Cursor, LangGraph, Taintwall) ]
   │  OIDC JWT / OAuth 2.1 / SPIFFE X.509-SVID mTLS / JWT-SVID / gw_tok
   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                     VEILGATE (Single Go Binary)                            │
│                                                                            │
│  1. Zero-Trust AuthN   ──▶ OIDC/JWKS, OAuth 2.1 PRM, SPIFFE/SPIRE, mTLS    │
│  2. Sub-µs CEL RBAC    ──▶ 1.1µs in-process cel-go (principal.* & mcp.*)   │
│  3. Rug-Pull Pinning   ──▶ Canonical 64-hex SHA-256 tool schema lockfile   │
│  4. Input/Output DLP   ──▶ JSON-aware cmd-injection block & secret redact  │
│  5. Cred Isolation     ──▶ RFC 8693 exchange, OAuth2 CC, Ed25519 ID JWT    │
│  6. Audit & Telemetry  ──▶ SHA-256 hash-chained logs, OTLP, Live SSE DAG   │
└────────────────────────────────────────────────────────────────────────────┘
   │                          │                          │
   ▼                          ▼                          ▼
[ Streamable HTTP MCP ]  [ Legacy SSE MCP ]     [ Inline stdio Subprocess ]
```

---

## 60-Second Quickstart

### 1. Build & Validate
```bash
go build -o ./veilgate ./cmd/gateway
./veilgate --validate --config config.yaml
./veilgate --config config.yaml
```

### 2. Minimal Enterprise Config (OIDC + SPIFFE + CEL RBAC + Inline `stdio`)
```yaml
server:
  addr: ":8080"
  streamable_http_enabled: true
  aggregation_enabled: true

auth:
  require_auth: true
  jwt:
    enabled: true
    jwks_url: "https://idp.corp.internal/.well-known/jwks.json"
    issuer: "https://idp.corp.internal"
    audience: "veilgate-mcp"
    roles_claim: "roles"
  spiffe:
    enabled: true
    trust_domains: ["corp.internal"]
    role_mappings:
      "spiffe://corp.internal/agent/*": ["finance-agent"]

policy:
  engine: "cel"
  default_effect: "deny"
  rules_path: "policies.example.yaml"

security:
  tool_pinning:
    mode: "enforce"
    lockfile: "tools.lock.json"

upstreams:
  - id: "github"
    base_url: "https://api.githubcopilot.com/mcp"
    auth_type: "rfc8693_token_exchange"
  - id: "localfs"
    transport: "stdio"
    command: "npx"
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
```

### 3. Example In-Process CEL Policy (`policies.example.yaml`)
```yaml
default_effect: "deny"
policies:
  - id: "deny-prod-delete"
    effect: "deny"
    match:
      tools: ["k8s_delete_pod", "banking_delete_account"]
  - id: "allow-finance-read"
    effect: "allow"
    when: "'finance-agent' in principal.roles && mcp.tool.startsWith('banking_get_')"
```

### 4. Verify Audit Chain Integrity & Run Tests
```bash
./veilgate --verify-audit /var/log/mcp-audit.jsonl
go test -race -count=1 ./...
go test -run=^$ -bench=BenchmarkCEL -benchmem ./internal/policy
```

---

## Verified Performance & Security Proof

Measured on the compiled `veilgate` binary across full live OIDC → CEL → RFC 8693 → Ed25519 identity signing → upstream → DLP → SHA-256 hash-chained audit pipeline:

| Metric / Control | Verified Result |
|---|---|
| **Concurrent Throughput** *(500 calls, 20 workers)* | **`11,267 RPS`** (`0` errors) |
| **Proxy Latency** *(full auth + CEL + RFC 8693 + DLP)* | **`1.43 ms` p50** / `4.04 ms` p95 / `6.33 ms` p99 |
| **In-Process CEL Evaluation** (`cel-go`) | **`~1.1 µs/eval`** |
| **TLS 1.3 mTLS + SPIFFE X.509-SVID** | Valid trust domain allowed (`3.54 ms`); rogue trust domain rejected (`HTTP 401`) |
| **SPIFFE JWT-SVID & OAuth 2.1 PRM** | RFC 9728 metadata + `401 WWW-Authenticate`; wrong-audience SVID rejected (`401`) |
| **RFC 8693 Token Exchange Cache** | `1` IdP exchange across `501` concurrent calls (zero stampede) |
| **Supply-Chain & DLP** | Unpinned/mutated tools blocked (`-32006`); command injection blocked (`-32003`) |
| **Tamper-Evident Audit Chain** | `100%` SHA-256 chain verified via `--verify-audit` + live `/internal/events/stream` SSE |

---

## Veilgate vs. Alternatives

| Capability | **Veilgate** | Raw MCP Servers | Generic API Gateways *(Kong / Envoy)* | Hosted Gateways *(Portkey / SaaS)* |
|---|---|---|---|---|
| **MCP Transports** | **Streamable HTTP (`2025-03-26`), SSE, & inline `stdio`** | Single transport | HTTP only (no MCP JSON-RPC awareness) | Mostly HTTP/SSE; limited `stdio` |
| **Enterprise Identity** | **OIDC/OAuth 2.1 PRM, SPIFFE/SPIRE mTLS & JWT-SVID, RFC 8693** | DIY / static keys | OIDC (no MCP tool scoping) | API keys / basic OAuth |
| **Tool-Level Policy** | **`1.1 µs` in-process CEL RBAC** (+ optional OPA) | None | Route-level only | Coarse allow/deny |
| **Tool Rug-Pull Pinning** | **Canonical 64-hex SHA-256 schema lockfile** | None | None | None |
| **Throughput & Footprint** | **`11,267 RPS` / `1.43 ms` p50** (1 Go binary) | Unproxied | Heavy control plane + custom plugins | SaaS hop (`+20–80 ms`) |
| **Deployment** | Self-hosted BYOC / K8s Helm chart | Per-server sprawl | Complex infra | SaaS-first |

---

## Production & Operations

- **Kubernetes Ready:** `/livez` + `/readyz` probes, Prometheus `/metrics`, async **OTLP/HTTP** trace export, `fsnotify` hot-reload, and a ready-to-use Helm chart in [`deploy/helm/veilgate`](deploy/helm/veilgate).
- **Config Reference:** [`config.yaml`](config.yaml) | [`policies.example.yaml`](policies.example.yaml) | [`policy.rego`](policy.rego) | [`dlp_rules.json`](dlp_rules.json) | [`deploy/demo-stack`](deploy/demo-stack).

---

## Works Standalone. Stronger Together.

Deploy **Veilgate** alone in 15 minutes — zero external dependencies. RBAC stops unauthorized calls; when you're ready to stop *hijacked authorized* calls and optimize LLM spend, snap in the other two single-binary Go proxies over one shared wire contract (`gw_tok`, `X-Session-ID`, `traceparent`, `X-Taint-State`):

| Layer | Project | What It Owns | Standalone Superpower |
|---|---|---|---|
| **Runtime IFC Firewall** | [**Taintwall**](https://github.com/Askeban/taintwall) | Prompt-injection exfil defense & secret virtualization | `0.0%` AgentDojo ASR, `«sec:...»` wire handles, EU AI Act Art. 12 audit DAG |
| **Enterprise MCP Gateway** | [**Veilgate**](https://github.com/Askeban/veilgate-secure-gateway) *(this repo)* | Zero-trust MCP auth, CEL RBAC & tool pinning | OIDC/SPIFFE mTLS, `1.1µs` CEL, `11,267 RPS`, HTTP/SSE/inline `stdio` |
| **LLM Cost & Residency Router** | [**LLM Router**](https://github.com/Askeban/llm-router-go) | Complexity routing, caching & taint-aware pinning | `37.5%` cost savings, `713ns/op` scorer, `15,075 RPS`, `0.15ms` cache |

```text
                    ┌──▶ [ LLM Router (Cost / Failover / Residency) ] ──▶ OpenAI / Anthropic / vLLM
[ AI Agent ] ──▶ [ Taintwall (Runtime IFC Firewall) ]
                    └──▶ [ Veilgate (MCP OIDC / SPIFFE / CEL RBAC) ]  ──▶ Corp & 3rd-Party MCP Servers
```

*Veilgate proves **who**; Taintwall proves **why**; LLM Router proves **where**.*

**How They Interoperate Out of the Box:**
- **With [Taintwall](https://github.com/Askeban/taintwall):** Veilgate verifies/mints Mode B `gw_tok.<jwt>` tokens, shares canonical 64-hex SHA-256 tool pins, bridges OIDC/SPIFFE roles via `POST /internal/auth/resolve`, and streams real-time MCP decisions on `GET /internal/events/stream` into Taintwall's causal audit DAG.
- **With [LLM Router](https://github.com/Askeban/llm-router-go):** Verified agent identity (`gw_tok.<jwt>`) and W3C `traceparent` correlate MCP tool calls and LLM inference spend/budgets across one unified trace.
- **Zero Lock-In:** Use 1, 2, or all 3 — every binary runs standalone in 15 minutes with zero shared database or control-plane daemon required.

---

## License
Apache License 2.0 — see [LICENSE](LICENSE).
