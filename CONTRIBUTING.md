# Contributing to PLOMID-MCP

PLOMID-MCP is an Apache-2.0 licensed open-source project. Contributions must
preserve the documented MCP contract, security boundaries, and PLOMID adapter
invariants.

## Development requirements

Requirements are pinned in `rust-toolchain.toml` (Rust 1.99.0). Before opening a
change, run:

```bash
cargo fmt --all -- --check
cargo test --workspace --all-targets --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --workspace --release --locked
python3 scripts/validate_docs.py
git diff --check
```

Do not add credentials, customer data, generated secrets, or private PLOMID
endpoint details to commits. New tools require a documented contract, bounded
inputs/outputs, authorization classification, negative tests, explicit
capability status, and updates to the MCP contract/conformance scripts.

## Testing layout policy

Rust tests must be placed only in dedicated `tests/` folders owned by the
relevant crate/module—never inline in production source files and never in a
workspace-root `tests/` directory. Declare module tests from the owning module,
for example:

```rust
#[cfg(test)]
#[path = "tests/plomid.rs"]
mod tests;
```

Keep live tests `#[ignore]`d and gated by explicit environment variables such as
`PLOMID_TEST_DATABASE_URL` (plus `PLOMID_TEST_TLS_DATABASE_URL` and trusted
`SSL_CERT_FILE` for TLS). See `dev_docs/testing.mdx` for the full test map and
commands. Do not weaken assertions, skip tests, or add suppressions to make a
check pass.

## Security and contract changes

- Preserve SQL one-statement/read-only validation, comment/quote/dollar-quote/
  escape-string lexer safety, schema allowlists, and all resource limits.
- Keep backend errors redacted and stable (`BACKEND_UNAVAILABLE`,
  `WRITE_OUTCOME_UNCERTAIN`); never expose credentials, URLs, parameters, rows,
  auth digests, or raw backend messages.
- Keep controlled writes off by default with DML-only validation, approval
  digest/token verification, idempotency reservations, schema policy, and
  connection discard on uncertain write outcomes.
- Update corresponding public docs under `mcp-docs/` and internal engineering
  docs under `dev_docs/`, including `docs.json` navigation when adding pages.
- `scripts/validate_docs.py` validates both documentation sites, navigation,
  required pages, frontmatter, orphan pages, and internal links.

## Pull requests

Describe the behavior change, security impact, compatibility assumptions, and
verification evidence (commands, exit codes, passed/failed/ignored counts, and
any unrun live/qualification checks). Changes to public tool names, schemas,
access levels, transport behavior, or stable error categories require updates
to `mcp-docs/tools/`, `dev_docs/`, and the capability conformance scripts.
