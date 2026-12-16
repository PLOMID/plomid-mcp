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
    let rendered = metrics.render(2);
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
            },
            false,
        )
        .expect("auth policy"),
        http_concurrency: 8,
        rate_limit_per_minute: 60,
        http_header_read_timeout_secs: 10,
        max_sessions: 8,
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
