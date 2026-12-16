//
// © 2026 PLOMID Technologies INDIA
//
// HTTP transport tests: guard-based metrics accounting, MCP path matching,
// authentication status behavior, security headers, and readiness probes.

use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use super::{
    ActiveRequestGuard, HttpMetrics, denied_tool_call, is_mcp_path, required_scope_for_tool, serve,
    session_capacity_exhausted, starts_new_session, with_retry_after,
};
use crate::{
    config::{Config, OperatingMode, SecretUrl},
    database::UnconfiguredDatabase,
    mcp::McpServer,
};
use axum::http::{Method, StatusCode};
use plomid_security::{AuthFileConfig, AuthPolicy, AuthTokenConfig, RequestIdentity};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const SECRET_DIGEST: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";

#[test]
fn active_request_metrics_are_released_when_guard_is_dropped() {
    let metrics = Arc::new(HttpMetrics::default());
    metrics.active_requests.fetch_add(1, Ordering::Relaxed);
    let guard = ActiveRequestGuard {
        metrics: metrics.clone(),
        started: Instant::now(),
    };
    drop(guard);
    assert_eq!(metrics.active_requests.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.duration_count.load(Ordering::Relaxed), 1);
    assert!(metrics.duration_ms_sum.load(Ordering::Relaxed) < 1_000);
}

#[test]
fn duration_histogram_renders_cumulative_buckets_and_infinity() {
    let metrics = HttpMetrics::default();
    metrics.record_duration(Duration::from_millis(3));
    metrics.record_duration(Duration::from_millis(120));
    metrics.record_duration(Duration::from_millis(45_000));
    let rendered = metrics.render(2, &crate::metrics::MetricsRegistry::default(), None);
    assert!(metrics.duration_count.load(Ordering::Relaxed) == 3);
    assert!(rendered.contains("plomid_http_request_duration_ms_bucket{le=\"5\"} 1"));
    assert!(rendered.contains("plomid_http_request_duration_ms_bucket{le=\"250\"} 2"));
    assert!(rendered.contains("plomid_http_request_duration_ms_bucket{le=\"+Inf\"} 3"));
    assert!(rendered.contains("plomid_http_request_duration_ms_count 3"));
    assert!(rendered.contains("plomid_http_sessions 2"));
    assert!(rendered.contains("plomid_http_rate_limited_total 0"));
}

#[test]
fn only_session_creating_posts_are_counted_against_the_session_cap() {
    assert!(starts_new_session(&Method::POST, "/mcp", false));
    assert!(!starts_new_session(&Method::POST, "/mcp", true));
    assert!(!starts_new_session(&Method::GET, "/mcp", false));
    assert!(!starts_new_session(&Method::POST, "/healthz", false));
    assert!(session_capacity_exhausted(4, 4));
    assert!(!session_capacity_exhausted(3, 4));
}

#[test]
fn session_capacity_rejection_returns_503_with_retry_after() {
    let response = with_retry_after(
        StatusCode::SERVICE_UNAVAILABLE,
        5,
        "session capacity exhausted\n",
    );
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("5")
    );
}

#[test]
fn mcp_path_matching_does_not_treat_similar_paths_as_mcp() {
    assert!(is_mcp_path("/mcp"));
    assert!(is_mcp_path("/mcp/"));
    assert!(is_mcp_path("/mcp/session"));
    assert!(!is_mcp_path("/mcp-invalid"));
    assert!(!is_mcp_path("/mcpx"));
}

fn http_config(port: u16) -> Config {
    Config {
        database_url: Some(SecretUrl::parse("postgresql://reader@localhost/plomid").unwrap()),
        mode: OperatingMode::ReadOnly,
        log_level: "info".into(),
        bind: format!("127.0.0.1:{port}").parse().unwrap(),
        allowed_hosts: vec!["localhost".into(), "127.0.0.1".into(), "::1".into()],
        allowed_origins: Vec::new(),
        max_request_body_bytes: 16 * 1024,
        max_rows: 10,
        max_result_bytes: 1024,
        pool_size: 2,
        max_concurrent_queries: 2,
        auth: AuthPolicy::from_file(
            AuthFileConfig {
                required: Some(true),
                tokens: Some(vec![AuthTokenConfig {
                    token_sha256: SECRET_DIGEST.into(),
                    subject: "agent".into(),
                    tenant: None,
                    scopes: vec!["mcp:read".into(), "sql:read".into(), "schema:read".into()],
                    schemas: vec!["public".into()],
                }]),
                oidc: None,
                mtls_clients: None,
            },
            false,
        )
        .expect("auth policy"),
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

fn pick_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

async fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(address).await.expect("connect");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut response = String::new();
    stream.read_to_string(&mut response).await.expect("read");
    let (head, response_body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), response_body.to_string())
}

async fn wait_for_health(address: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(mut stream) = TcpStream::connect(address).await {
            let _ = stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await;
            let mut response = String::new();
            let _ = stream.read_to_string(&mut response).await;
            if response.starts_with("HTTP/1.1 200") {
                return;
            }
        }
        assert!(Instant::now() < deadline, "HTTP test server did not start");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn http_transport_serves_probes_metrics_headers_and_auth_failures() {
    let port = pick_loopback_port();
    let config = http_config(port);
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server = McpServer::with_database(config.clone(), Arc::new(UnconfiguredDatabase::new()))
        .expect("server");
    let task = tokio::spawn(async move { serve(server, &config).await });
    wait_for_health(address).await;

    let (status, _, body) = request(address, "GET", "/healthz", &[], "").await;
    assert_eq!(status, 200);
    assert_eq!(body, "ok\n");

    let (status, headers, _) = request(address, "GET", "/metrics", &[], "").await;
    assert_eq!(status, 200);
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("x-content-type-options: nosniff")
    );
    let (_, _, metrics) = request(address, "GET", "/metrics", &[], "").await;
    assert!(metrics.contains("plomid_http_requests_total"));

    let (status, _, _) = request(address, "GET", "/readyz", &[], "").await;
    assert_eq!(status, 503);

    let (status, _, _) = request(address, "POST", "/mcp", &[], "{}").await;
    assert_eq!(status, 401);
    let (status, _, _) = request(
        address,
        "POST",
        "/mcp",
        &[("Authorization", "Bearer wrong-token")],
        "{}",
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = request(
        address,
        "POST",
        "/mcp",
        &[("Authorization", "Bearer secret")],
        "not-json",
    )
    .await;
    assert!((400..500).contains(&status), "unexpected status {status}");
    let (status, _, _) = request(address, "POST", "/mcp-invalid", &[], "{}").await;
    assert_eq!(status, 404);

    task.abort();
}

#[tokio::test]
async fn rate_limited_requests_return_retry_after() {
    let port = pick_loopback_port();
    let mut config = http_config(port);
    config.rate_limit_per_minute = 1;
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server = McpServer::with_database(config.clone(), Arc::new(UnconfiguredDatabase::new()))
        .expect("server");
    let task = tokio::spawn(async move { serve(server, &config).await });
    wait_for_health(address).await;

    let auth = [("Authorization", "Bearer secret")];
    let (first, _, _) = request(address, "POST", "/mcp", &auth, "not-json").await;
    assert!((400..500).contains(&first), "unexpected status {first}");
    let (second, headers, _) = request(address, "POST", "/mcp", &auth, "not-json").await;
    assert_eq!(second, 429);
    assert!(
        headers.to_ascii_lowercase().contains("retry-after: 60"),
        "missing Retry-After header: {headers}"
    );
    let (_, _, metrics) = request(address, "GET", "/metrics", &[], "").await;
    assert!(metrics.contains("plomid_http_rate_limited_total 1"));

    task.abort();
}

#[tokio::test]
async fn mtls_requires_a_trusted_client_certificate_and_maps_its_fingerprint() {
    use plomid_security::AuthMtlsClientConfig;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use sha2::{Digest, Sha256};

    let directory = tempfile::tempdir().expect("tempdir");
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "PLOMID Test CA");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let server_key = KeyPair::generate().expect("server key");
    let mut server_params =
        CertificateParams::new(vec!["127.0.0.1".into()]).expect("server params");
    server_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("server cert");

    let client_key = KeyPair::generate().expect("client key");
    let mut client_params = CertificateParams::default();
    client_params
        .distinguished_name
        .push(DnType::CommonName, "mtls-agent");
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .expect("client cert");
    let client_fingerprint = Sha256::digest(client_cert.der().as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();

    let cert_path = directory.path().join("server.pem");
    let key_path = directory.path().join("server-key.pem");
    let ca_path = directory.path().join("client-ca.pem");
    std::fs::write(&cert_path, server_cert.pem()).expect("write cert");
    std::fs::write(&key_path, server_key.serialize_pem()).expect("write key");
    std::fs::write(&ca_path, ca_cert.pem()).expect("write ca");

    let port = pick_loopback_port();
    let mut config = http_config(port);
    config.tls_cert = Some(cert_path.clone());
    config.tls_key = Some(key_path.clone());
    config.tls_client_ca = Some(ca_path);
    config.auth = AuthPolicy::from_file(
        AuthFileConfig {
            required: Some(true),
            tokens: None,
            oidc: None,
            mtls_clients: Some(vec![AuthMtlsClientConfig {
                cert_sha256: client_fingerprint,
                subject: "mtls-agent".into(),
                tenant: None,
                scopes: vec!["mcp:read".into(), "schema:read".into(), "sql:read".into()],
                schemas: vec!["public".into()],
            }]),
        },
        true,
    )
    .expect("auth policy");
    let server = McpServer::with_database(config.clone(), Arc::new(UnconfiguredDatabase::new()))
        .expect("server");
    let task = tokio::spawn(async move { serve(server, &config).await });
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(address).await.is_err() {
        assert!(Instant::now() < deadline, "mTLS listener did not start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "mtls-test", "version": "1"}}
    })
    .to_string();
    let url = format!("https://{address}/mcp");

    let client_without_cert = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_cert.pem().as_bytes()).unwrap())
        .build()
        .expect("client");
    let rejected = client_without_cert
        .post(&url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(body.clone())
        .send()
        .await;
    assert!(
        rejected.is_err(),
        "client without certificate unexpectedly connected"
    );

    let identity = reqwest::Identity::from_pem(
        format!("{}{}", client_cert.pem(), client_key.serialize_pem()).as_bytes(),
    )
    .expect("client identity");
    let client_with_cert = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_cert.pem().as_bytes()).unwrap())
        .identity(identity)
        .build()
        .expect("client");
    let response = client_with_cert
        .post(&url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(body)
        .send()
        .await
        .expect("mTLS request");
    assert_eq!(response.status(), 200);

    task.abort();
}

#[test]
fn tool_scope_gate_maps_tools_and_denies_missing_scopes() {
    let limited = RequestIdentity {
        subject: "limited".into(),
        tenant: None,
        scopes: vec!["mcp:read".into()],
        schemas: Vec::new(),
    };
    let query = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plomid.sql.query","arguments":{}}}"#;
    assert_eq!(
        denied_tool_call(query.as_bytes(), &limited).as_deref(),
        Some("plomid.sql.query")
    );
    let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"plomid.sql.execute","arguments":{}}}]"#;
    assert_eq!(
        denied_tool_call(batch.as_bytes(), &limited).as_deref(),
        Some("plomid.sql.execute")
    );
    let allowed = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plomid.status","arguments":{}}}"#;
    assert_eq!(denied_tool_call(allowed.as_bytes(), &limited), None);
    assert_eq!(denied_tool_call(b"not-json", &limited), None);
    assert_eq!(required_scope_for_tool("unknown.tool"), None);
}

async fn mcp_post(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    value: serde_json::Value,
) -> (u16, String) {
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(token)
        .json(&value)
        .send()
        .await
        .expect("mcp request");
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    (status, body)
}

async fn mcp_rpc(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    id: u64,
    method: &str,
    params: serde_json::Value,
) -> (u16, String) {
    mcp_post(
        client,
        url,
        token,
        serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
    )
    .await
}

#[tokio::test]
async fn http_transport_rejects_non_loopback_without_tls() {
    let mut config = http_config(8080);
    config.bind = "0.0.0.0:8080".parse().unwrap();
    let server = McpServer::with_database(config.clone(), Arc::new(UnconfiguredDatabase::new()))
        .expect("server");
    let error = serve(server, &config)
        .await
        .expect_err("remote bind without TLS");
    assert!(error.to_string().contains("TLS"));
}

/// Regression test: per-tool scopes and audit subjects must survive rmcp's
/// spawned session/stateless tasks. Previously the authenticated identity
/// lived only in a tokio task-local set by HTTP middleware, which spawned
/// tool execution did not inherit, so any valid token could invoke any tool
/// (including controlled writes) and audit events recorded `subject=None`.
#[tokio::test]
async fn http_tool_scopes_are_enforced_over_real_transport() {
    use sha2::{Digest, Sha256};

    fn digest(token: &str) -> String {
        Sha256::digest(token.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
    fn token_cfg(subject: &str, token: &str, scopes: &[&str]) -> AuthTokenConfig {
        AuthTokenConfig {
            token_sha256: digest(token),
            subject: subject.into(),
            tenant: Some("test".into()),
            scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
            schemas: vec!["public".into()],
        }
    }

    let directory = tempfile::tempdir().expect("tempdir");
    let audit_path = directory.path().join("audit.jsonl");
    let port = pick_loopback_port();
    let mut config = http_config(port);
    config.mode = OperatingMode::ControlledWrite;
    config.write_enabled = true;
    config.write_approval_token_sha256 = Some("00".repeat(32));
    config.audit_log_path = Some(audit_path.clone());
    config.auth = AuthPolicy::from_file(
        AuthFileConfig {
            required: Some(true),
            tokens: Some(vec![
                token_cfg("test-limited", "limited-secret", &["mcp:read"]),
                token_cfg(
                    "test-reader",
                    "reader-secret",
                    &["mcp:read", "sql:read", "schema:read"],
                ),
                token_cfg(
                    "test-writer",
                    "writer-secret",
                    &["mcp:read", "sql:read", "schema:read", "sql:write"],
                ),
            ]),
            oidc: None,
            mtls_clients: None,
        },
        false,
    )
    .expect("auth policy");
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server = McpServer::with_database(config.clone(), Arc::new(UnconfiguredDatabase::new()))
        .expect("server");
    let task = tokio::spawn(async move { serve(server, &config).await });
    wait_for_health(address).await;

    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/mcp");
    for (id, token) in [(1, "writer-secret"), (2, "limited-secret")] {
        let (status, _) = mcp_rpc(
            &client,
            &url,
            token,
            id,
            "initialize",
            serde_json::json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "scope-test", "version": "1"}
            }),
        )
        .await;
        assert_eq!(status, 200, "initialize for {token}");
        let _ = mcp_post(
            &client,
            &url,
            token,
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        )
        .await;
    }

    let (status, body) = mcp_rpc(
        &client,
        &url,
        "writer-secret",
        3,
        "tools/call",
        serde_json::json!({"name": "plomid.status", "arguments": {}}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("database_status"), "writer status: {body}");

    let (status, body) = mcp_rpc(
        &client,
        &url,
        "limited-secret",
        4,
        "tools/call",
        serde_json::json!({
            "name": "plomid.sql.query",
            "arguments": {"sql": "SELECT 1 AS one", "row_limit": 5}
        }),
    )
    .await;
    assert_eq!(status, 403, "limited sql.query must be denied: {body}");

    let (status, _) = mcp_rpc(
        &client,
        &url,
        "limited-secret",
        5,
        "tools/call",
        serde_json::json!({"name": "plomid.schema.list_databases", "arguments": {}}),
    )
    .await;
    assert_eq!(status, 403, "limited list_databases must be denied");

    let (status, _) = mcp_rpc(
        &client,
        &url,
        "reader-secret",
        6,
        "tools/call",
        serde_json::json!({
            "name": "plomid.sql.execute",
            "arguments": {
                "sql": "INSERT INTO write_probe VALUES ($1)",
                "parameters": ["x"],
                "timeout_ms": 5000,
                "approval_token": "whatever-approval-token-000000",
                "idempotency_key": "http-scope-test-reader-001"
            }
        }),
    )
    .await;
    assert_eq!(status, 403, "reader sql.execute must be denied");

    // The writer passes the scope gate and reaches the handler, which then
    // rejects the wrong approval token.
    let (status, body) = mcp_rpc(
        &client,
        &url,
        "writer-secret",
        7,
        "tools/call",
        serde_json::json!({
            "name": "plomid.sql.execute",
            "arguments": {
                "sql": "INSERT INTO write_probe VALUES ($1)",
                "parameters": ["x"],
                "timeout_ms": 5000,
                "approval_token": "wrong-approval-token-0000000000",
                "idempotency_key": "http-scope-test-writer-001"
            }
        }),
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        body.contains("write approval token is invalid"),
        "writer execute should reach approval check: {body}"
    );

    let audit = std::fs::read_to_string(&audit_path).expect("audit log");
    assert!(
        audit.contains("test-writer"),
        "writer audit subject missing: {audit}"
    );
    assert!(
        audit.contains("test-limited") && audit.contains("authorization_failed"),
        "limited denial audit missing: {audit}"
    );

    task.abort();
}
