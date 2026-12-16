# PLOMID-MCP Architecture

## Scope

PLOMID-MCP is a standalone MCP adapter and policy boundary. It does not read
PLOMID storage files, link to private engine internals, provide shell/file
execution, or create a second database.

## Current architecture

```text
MCP client
    |                         |
    | STDIO / rmcp             | Streamable HTTP / rmcp
    v                         v
PLOMID-MCP application and transport boundary
    |-- CLI/configuration and redaction
    |-- transport::limited_stdio / transport::http
    |-- HTTP middleware: observe/metrics -> authenticate (mTLS/bearer/OIDC)/scope
    |   -> rate -> session cap -> concurrency; resumable SSE via bounded store
    |-- MCP tool contracts and policy (rmcp McpServer), per-tool metrics, audit events
    |-- status/capability services
    `-- Arc<dyn PlomidDatabase>
            |
            `-- PLOMID PostgreSQL-wire driver with pooling, TLS, schema policy,
                and compatibility read/write handling
```

The local HTTP transport is enabled only through the explicit `http` command.
Loopback HTTP is the default. Remote deployment requires direct TLS and
configured bearer identities; authenticated requests receive scope, tenant,
and schema policy before reaching MCP tools. `/mcp` (and `/mcp/*`) is the MCP
route; `/healthz`, `/readyz`, and `/metrics` are probes/aggregates.

## Boundaries and invariants

1. All database access must cross `PlomidDatabase`.
2. STDOUT is reserved for MCP protocol data in STDIO mode; logs use STDERR.
3. Database URLs and credentials are never returned by tools or logs.
4. SQL validation uses a comment/quote/escape-string/dollar-quote-aware lexer
   plus PostgreSQL-dialect AST checks for read safety; database grants remain
   authoritative.
5. Write operations are advertised only in explicitly enabled controlled-write
   mode and require approval, single DML validation (`INSERT`/`UPDATE`/`DELETE`/
   `MERGE`), durable hashed idempotency protection, and schema policy.
6. Backend failures map to `BACKEND_UNAVAILABLE`; uncertain write outcomes map
   to `WRITE_OUTCOME_UNCERTAIN` with connection discard.
7. Every tool response is bounded by server-side limits; HTTP has body,
   concurrency, rate, Host/Origin, and security-header controls.
8. Capability claims distinguish configured, implemented, and
   integration-validated behavior.
9. Non-loopback HTTP binds require TLS and configured authentication policy.
10. Rust tests live only in dedicated module/crate `tests/` folders, never
    inline in source and never in a workspace-root `tests/` directory.

## Dependency decisions

- MCP: official published `rmcp` 3.5.1, pinned through `Cargo.lock`.
- Runtime: Tokio.
- HTTP: Axum hosting the official RMCP Streamable HTTP service with rustls.
- Configuration: Clap CLI and environment variables, TOML file, CLI precedence;
  unknown TOML fields rejected.
- Serialization: Serde/Serde JSON and schemars schemas.
- Authentication: SHA-256 token digests with constant-time comparison, OIDC
  JWT verification with periodic JWKS refresh, mTLS client-certificate
  fingerprint mapping, and task-local scope/schema identity.
- Observability: Prometheus HTTP/per-tool/pool metrics and secret-free JSONL
  audit events.
- Database: `PlomidDatabase` trait; `deadpool-postgres` with rustls and
  `RESET search_path` connection recycling; TLS certificate verification always
  enabled.

## Developer documentation

- Public docs: `mcp-docs/` (usage, integration, configuration, operations,
  deployment, development, errors).
- Internal engineering docs: `dev_docs/` (architecture, configuration,
  development, testing, operations, security, MCP server internals, SQL policy,
  database adapter, transports, live qualification, review checklist).
- Validate both sites with `python3 scripts/validate_docs.py`.
