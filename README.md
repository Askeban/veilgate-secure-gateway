# Veilgate Secure MCP Gateway

A lightweight, open-source Go reverse proxy and security gateway for **Model Context Protocol (MCP)** servers.

## Features
- **RBAC & Policy Enforcement:** Local JSON (`policy.json`) or remote **Open Policy Agent (OPA)** authorization for both HTTP (`/mcp/{upstream}`) and SSE (`/sse` + `/message`) transports.
- **Input & Output DLP:** Configurable input keyword blocking and output regex redaction (`dlp_rules.json`) for leaked API keys/tokens.
- **Credential Injection & mTLS:** Injects upstream Bearer tokens or API keys from environment variables (`${VAR}`), supports client header pass-through (`forward`), and optional mutual TLS.
- **Resilience & Observability:** Per-upstream circuit breakers (`gobreaker`), per-role rate limiting (in-memory or Redis), SSE tool aggregation with caching, structured JSON audit logs, and Prometheus `/metrics`.
- **Stdio-to-HTTP Adapter:** Includes `cmd/adapter` to bridge local stdio MCP servers onto HTTP.

## Prerequisites
- Go 1.24+
- Docker (optional, for `deploy/docker-compose.yaml`)

## Quick Start

### 1. Run the Gateway
```bash
go run ./cmd/gateway --config config.yaml
```

You should see:
```text
INFO Starting Veilgate Secure MCP Gateway addr=:8080 policy_type=local
INFO Server listening addr=:8080
```

### 2. Health Check & Metrics
```bash
curl http://localhost:8080/healthz
curl http://localhost:8080/metrics
```

### 3. Test a Proxied MCP Request
Using `X-API-Key: secret-admin-key` (mapped to `admin` in `policy.json`):

```bash
curl -X POST http://localhost:8080/mcp/fs-1 \
  -H "Content-Type: application/json" \
  -H "X-API-Key: secret-admin-key" \
  -d '{
    "jsonrpc": "2.0",
    "method": "echo.call",
    "params": {"message": "Hello sk-1234567890abcdef"},
    "id": 1
  }'
```

- **Output DLP:** Secrets matching `dlp_rules.json` (e.g., `sk-...`, `AKIA...`, `ghp_...`) are redacted to `[REDACTED]`.
- **Input DLP:** Requests containing blocked patterns (e.g., `rm -rf`) return JSON-RPC error `-32003` (`Security Block`).

## Upstream Authentication Modes
Configure per-upstream auth in `config.yaml`:

```yaml
upstreams:
  # Service-account Bearer token expanded from environment
  - id: "github-remote"
    base_url: "https://api.githubcopilot.com/mcp"
    auth_type: "bearer"
    auth:
      token: "${GITHUB_SERVICE_PAT}"

  # Pass through the agent's own Authorization header
  - id: "github-user-context"
    base_url: "https://api.githubcopilot.com/mcp"
    auth_type: "forward"
    auth:
      header: "Authorization"
```

## Configuring mTLS
```yaml
server:
  addr: ":8443"
  mtls: true
  cert_file: "/path/to/server.pem"
  key_file: "/path/to/server.key"
  ca_file: "/path/to/ca.pem"

upstreams:
  - id: "secure-mcp"
    base_url: "https://secure-mcp-server:9443"
    client_cert_file: "/path/to/client.pem"
    client_key_file: "/path/to/client.key"
    ca_file: "/path/to/upstream-ca.pem"
```

## Configuring OPA (Open Policy Agent)
1. Start OPA: `opa run --server --addr :8181`
2. Load `policy.rego`:
   ```bash
   curl -X PUT http://localhost:8181/v1/policies/mcp \
     --data-binary @policy.rego
   ```
3. Update `config.yaml`:
   ```yaml
   server:
     policy_type: "opa"
     opa:
       server_url: "http://localhost:8181/v1/data/mcp/authz"
   ```

## Running Tests
```bash
go test -race ./...
```

## License
Licensed under the [Apache License 2.0](LICENSE).
