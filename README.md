# Veilgate Secure MCP Gateway

A single-binary, enterprise-ready, open-source Go security gateway and reverse proxy for **Model Context Protocol (MCP)** servers.

## Capabilities
- **Modern MCP Transports:** Native **Streamable HTTP (`2025-03-26`)** on `/mcp` (`initialize`, `Mcp-Session-Id`, `notifications/*`, `ping`, `tools/list`, `tools/call`) alongside legacy SSE (`/sse` + `/message`), direct `/mcp/{upstream}`, and a bundled **Stdio-to-HTTP Adapter** (`cmd/adapter`).
- **Zero-Trust Inbound AuthN:**
  - **OIDC / OAuth 2.1 Bearer JWT** (RS256 / ES256 / EdDSA with cached JWKS & nested role claims like `realm_access.roles`).
  - **MCP OAuth 2.1 Protected Resource Metadata (RFC 9728)** at `GET /.well-known/oauth-protected-resource` + `401 WWW-Authenticate` challenges for Claude Desktop, Cursor, and VS Code.
  - **SPIFFE / SPIRE Workload Identity:** X.509-SVID mTLS URI SAN & JWT-SVID verification with trust-domain allowlists and wildcard SPIFFE ID → role mapping.
  - **Taintwall Mode B `gw_tok.<jwt>` Interoperability:** EdDSA/ES256 verification with bounded `jti` replay protection + outbound `taintwall_gwtok` minting & `POST /internal/auth/resolve` role bridge.
  - **mTLS & API Keys** for workload and local dev setups.
- **In-Process CEL Authorization (`cel-go`):** Sub-microsecond (`~1.1 µs/eval`) policy engine over `principal.*` (`subject`, `spiffe_id`, `roles`, `scopes`, `claims`) and `mcp.*` (`method`, `upstream`, `tool`, `arguments`), plus optional **OPA** and local JSON RBAC.
- **Supply-Chain & DLP Defense:**
  - **Tool Definition Pinning (Anti-Rug-Pull):** Taintwall-compatible canonical JSON SHA-256 pinning (`observe` / `enforce` + `tools.lock.json`).
  - **JSON-Aware Input DLP & Output Secret Redaction:** Inspects JSON argument values and redacts leaked API keys/tokens (`dlp_rules.json`).
- **Outbound Credential Isolation & Identity Propagation:**
  - Static `env://` / `file://` / `${VAR}` secrets, **OAuth2 Client Credentials**, **RFC 8693 Token Exchange**, and **Ed25519 Signed Identity Assertion JWTs** (`X-Veilgate-Identity` / `taintwall_gwtok`).
- **Observability & Audit:**
  - Async **OTLP/HTTP** trace export enriched with `mcp.tool`, `principal.subject`, `principal.spiffe_id`, `policy.rule_id`, and `session.id`.
  - **SHA-256 Hash-Chained JSONL Audit Logs** with built-in `--verify-audit` tamper verifier, Prometheus `/metrics`, and Kubernetes `/livez` + `/readyz` probes (plus Helm chart in `deploy/helm/veilgate`).

## Quick Start

### 1. Validate Configuration & Run
```bash
go build -o ./gateway ./cmd/gateway
./gateway --validate --config config.yaml
./gateway --config config.yaml
```

### 2. Verify a Hash-Chained Audit Log
```bash
./gateway --verify-audit /var/log/mcp-audit.jsonl
```

### 3. Run Full Test Suite & CEL Benchmark
```bash
go test -race -count=1 ./...
go test -run=^$ -bench=BenchmarkCEL -benchmem ./internal/policy
```

## Configuration Examples
- **Gateway Config:** [`config.yaml`](config.yaml)
- **In-Process CEL Policies:** [`policies.example.yaml`](policies.example.yaml)
- **OPA Rego Policy:** [`policy.rego`](policy.rego)
- **DLP Rules:** [`dlp_rules.json`](dlp_rules.json)
- **Helm Chart:** [`deploy/helm/veilgate`](deploy/helm/veilgate)

## License
Licensed under the [Apache License 2.0](LICENSE).
