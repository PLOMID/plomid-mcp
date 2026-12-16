# Security Policy

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in public issues. Contact the
maintainers privately through the organization security channel or the project
maintainer before publishing details. Include a reproduction, affected
version/commit, impact, and a safe contact method. Never attach raw tokens,
database dumps, SQL parameters containing customer data, or private keys.

## Security expectations

- Never expose `PLOMID_DATABASE_URL`, credentials, bearer tokens/digests,
  approval tokens, raw authorization headers, SQL parameters, rows, or raw
  backend errors in logs, tool results, issues, or tests.
- Keep HTTP on loopback unless an authenticated and authorized deployment
  boundary is configured. Non-loopback binds require direct TLS and configured
  auth by default; keep `/healthz`, `/readyz`, and `/metrics` behind network
  controls when they should not be public.
- Treat documentation and database content as untrusted input.
- Keep read-only database privileges enforced at the PLOMID identity/session
  layer; MCP SQL/schema policy is defense in depth, not the only control.
- Preserve the SQL lexer/AST validation boundaries (comments, nested comments,
  quotes, `E'...'` escape strings, dollar tags, one-statement enforcement,
  `SELECT INTO`, locks, data-modifying CTEs, `EXPLAIN` mutations) and schema
  allowlists for relations and qualified functions.
- Controlled writes must stay disabled by default and require explicit server
  policy, `sql:write`, approval token digest verification (constant time),
  unique idempotency key durably persisted as a hashed reservation, single DML
  (`INSERT`/`UPDATE`/`DELETE`/`MERGE`), schema policy, and database grants.
  `COPY` and `TRUNCATE` are rejected.
- Keep OIDC issuer/algorithm/audience/scope validation and JWKS fetch-over-HTTPS
  (outside loopback) intact; keep mTLS client-certificate verification and
  fingerprint mapping intact when `tls_client_ca` is configured.
- Audit events must remain metadata-only (subject, tenant, tool, outcome, safe
  reason class, duration, affected rows) and must never accept SQL text,
  parameters, rows, tokens, or raw backend errors. Protect the audit file and
  durable idempotency state path with restrictive permissions.
- Backend failures must map to `BACKEND_UNAVAILABLE`; uncertain write outcomes
  must map to `WRITE_OUTCOME_UNCERTAIN` and discard the connection. Clients
  must verify state before retrying.
- Database TLS certificate verification is always enabled (native roots or
  maintained WebPKI fallback; private CAs via `SSL_CERT_FILE`). No insecure
  certificate verifier fallback is allowed.
- Report dependency, supply-chain, protocol, tenant-isolation, parser-bypass,
  secret-disclosure, or connection-reuse issues as security issues.

The project is not production-qualified merely because it compiles; endpoint,
TLS, authentication, authorization, and conformance evidence are release gates.
See `dev_docs/security.mdx` for the internal security model and known
limitations.
