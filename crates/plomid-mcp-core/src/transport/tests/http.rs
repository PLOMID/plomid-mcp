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
    ActiveRequestGuard, HttpMetrics, is_mcp_path, serve, session_capacity_exhausted,
    starts_new_session, with_retry_after,
};
use crate::{
    config::{Config, OperatingMode, SecretUrl},
    database::UnconfiguredDatabase,
    mcp::McpServer,
};
use axum::http::{Method, StatusCode};
use plomid_security::{AuthFileConfig, AuthPolicy, AuthTokenConfig};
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
