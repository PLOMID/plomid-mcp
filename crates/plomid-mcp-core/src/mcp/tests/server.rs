//
// © 2026 PLOMID Technologies INDIA
//
// MCP server composition tests: advertised server info/instructions, prompt
// behavior, and in-process write idempotency key reservations.

use std::{sync::Arc, time::Duration};

use plomid_security::AuthPolicy;
use rmcp::ServerHandler;

use super::McpServer;
use crate::{
    config::{Config, OperatingMode, SecretUrl},
    database::UnconfiguredDatabase,
};

fn config() -> Config {
    Config {
        database_url: Some(SecretUrl::parse("postgresql://reader@localhost/plomid").unwrap()),
        mode: OperatingMode::ReadOnly,
        log_level: "info".into(),
        bind: "127.0.0.1:8080".parse().unwrap(),
        allowed_hosts: vec!["localhost".into()],
        allowed_origins: Vec::new(),
        max_request_body_bytes: 4 * 1024 * 1024,
        max_rows: 1_000,
        max_result_bytes: 8 * 1024 * 1024,
        pool_size: 4,
        max_concurrent_queries: 4,
        auth: AuthPolicy::from_file(Default::default(), false).unwrap(),
        http_concurrency: 8,
        rate_limit_per_minute: 60,
        http_header_read_timeout_secs: 10,
        max_sessions: 8,
        sse_enabled: true,
        sse_event_store_capacity: 4_096,
        sse_event_ttl_secs: 300,
        tls_client_ca: None,
        audit_log_path: None,
        write_idempotency_path: None,
        write_enabled: false,
        write_approval_token_sha256: None,
        write_approval_ttl_secs: 300,
        tls_cert: None,
        tls_key: None,
    }
}

#[test]
fn server_info_advertises_tools_prompts_and_safe_workflow_instructions() {
    let server =
        McpServer::with_database(config(), Arc::new(UnconfiguredDatabase::new())).expect("server");
    let info = server.get_info();
    assert_eq!(info.server_info.name, "plomid-mcp");
    assert_eq!(info.server_info.version, env!("CARGO_PKG_VERSION"));
    assert!(info.capabilities.tools.is_some());
    assert!(info.capabilities.prompts.is_some());
    let instructions = info.instructions.expect("instructions");
    assert!(instructions.contains("plomid.capabilities"));
    assert!(instructions.contains("read-only"));
}

#[tokio::test]
async fn unconfigured_database_health_is_reported_unavailable() {
    // Prompt routing is covered through the compiled MCP smoke/conformance
    // scripts; this test ensures server construction stays deterministic and
    // requires neither a database connection nor network listeners.
    let server =
        McpServer::with_database(config(), Arc::new(UnconfiguredDatabase::new())).expect("server");
    assert!(!server.database_health().await.expect("health").connected);
}

#[tokio::test]
async fn write_idempotency_reservation_rejects_duplicates_and_expires() {
    let server =
        McpServer::with_database(config(), Arc::new(UnconfiguredDatabase::new())).expect("server");
    assert!(
        server
            .claim_write("key-one", Duration::from_millis(30))
            .expect("claim")
    );
    assert!(
        !server
            .claim_write("key-one", Duration::from_millis(30))
            .expect("claim")
    );
    assert!(
        server
            .claim_write("key-two", Duration::from_millis(30))
            .expect("claim")
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        server
            .claim_write("key-one", Duration::from_millis(30))
            .expect("claim")
    );
}
