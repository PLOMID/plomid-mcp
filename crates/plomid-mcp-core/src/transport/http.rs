//
// © 2026 PLOMID Technologies INDIA
//
// PLOMID — Platform for Modern Intelligence and Data
//
// Author: Sainath Sapa
// Email: info.djsai@gmail.com
// GitHub: https://github.com/sainathsapa
// Organization: https://github.com/plomid
//
// Licensed under the Apache License, Version 2.0.
//
// Streamable HTTP transport with host/origin enforcement,
// authentication middleware, readiness checks, TLS support, and graceful
// local shutdown behavior.

use std::sync::Arc;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderName, HeaderValue, Method, Request, StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::get,
};
use plomid_security::{AuthError, AuthPolicy, RequestIdentity};
use rmcp::transport::{
    StreamableHttpServerConfig, StreamableHttpService,
    streamable_http_server::session::{EventStore, local::LocalSessionManager},
};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::{
    audit::{AuditEvent, AuditLog, AuditOutcome},
    config::Config,
    database::{PlomidDatabase, PoolStats},
    mcp::McpServer,
    metrics::MetricsRegistry,
};

use super::{
    event_store::BoundedEventStore,
    mtls::{ClientCertificate, MtlsAcceptor, rustls_config_with_client_ca},
};

/// Header carrying the MCP session identifier.
const SESSION_ID_HEADER: &str = "mcp-session-id";

/// Upper bound (milliseconds) of each request-duration histogram bucket.
const DURATION_BUCKETS_MS: [u64; 12] = [
    5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000,
];

/// Start the production HTTP transport. Remote binds require TLS and
/// configured bearer identities; local binds retain the safe loopback default.
pub async fn serve(server: McpServer, config: &Config) -> Result<()> {
    if !config.bind.ip().is_loopback() && config.tls_cert.is_none() {
        bail!("remote HTTP binding requires configured TLS certificate and key");
    }
    config
        .auth
        .refresh_oidc()
        .await
        .context("failed to load OIDC signing keys")?;
    let cancellation = CancellationToken::new();
    if let Some(interval) = config.auth.oidc_refresh_interval() {
        let auth = config.auth.clone();
        let refresh_cancellation = cancellation.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = refresh_cancellation.cancelled() => break,
                    _ = ticker.tick() => {
                        if auth.refresh_oidc().await.is_err() {
                            tracing::warn!(
                                error_class = "oidc_jwks_refresh_failed",
                                "failed to refresh OIDC signing keys"
                            );
                        }
                    }
                }
            }
        });
    }
    let http_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(config.allowed_hosts.clone())
        .with_allowed_origins(config.allowed_origins.clone())
        .enforce_origin_validation()
        .with_json_response(!config.sse_enabled)
        .with_legacy_session_mode(false)
        .with_max_request_body_bytes(config.max_request_body_bytes)
        .with_cancellation_token(cancellation.clone());
    let database = server.database.clone();
    let mut sessions = LocalSessionManager::default();
    if config.sse_enabled {
        let event_store: Arc<dyn EventStore> = Arc::new(BoundedEventStore::new(
            config.sse_event_store_capacity,
            Duration::from_secs(config.sse_event_ttl_secs),
        ));
        sessions = sessions.with_event_store(event_store);
    }
    let sessions = Arc::new(sessions);
    let server_audit = server.audit.clone();
    let server_metrics = server.metrics.clone();
    // Capture the authenticated identity of the request that creates each
    // service instance. rmcp runs session workers and stateless handlers on
    // spawned tasks, which do not inherit tokio task-locals, so tool
    // authorization/audit must read the identity from the server instance.
    let service = StreamableHttpService::new(
        move || {
            Ok(server
                .clone()
                .with_http_identity(plomid_security::current_identity()))
        },
        sessions.clone(),
        http_config,
    );
    let http_state = Arc::new(HttpState {
        auth: config.auth.clone(),
        database: database.clone(),
        concurrency: Semaphore::new(config.http_concurrency),
        rate: Mutex::new(HashMap::new()),
        rate_limit_per_minute: config.rate_limit_per_minute,
        max_request_body_bytes: config.max_request_body_bytes,
        max_sessions: config.max_sessions,
        sessions: sessions.clone(),
        audit: server_audit,
        metrics: Arc::new(HttpMetrics::default()),
        mcp_metrics: server_metrics,
    });
    let app = Router::new()
        .route("/healthz", get(liveness))
        .route("/readyz", get(move || readiness(database.clone())))
        .route("/metrics", get(metrics))
        .nest_service("/mcp", service)
        .layer(from_fn_with_state(http_state.clone(), authenticate))
        .layer(from_fn_with_state(http_state.clone(), observe))
        .with_state(http_state);
    let header_timeout = Duration::from_secs(config.http_header_read_timeout_secs);
    if let (Some(cert), Some(key)) = (&config.tls_cert, &config.tls_key) {
        let tls = match &config.tls_client_ca {
            Some(client_ca) => rustls_config_with_client_ca(cert, key, client_ca)?,
            None => axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?,
        };
        let handle = axum_server::Handle::new();
        let mut listener = axum_server::bind(config.bind).acceptor(MtlsAcceptor::new(tls));
        listener
            .http_builder()
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(header_timeout);
        let listening_handle = handle.clone();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown(cancellation).await;
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(30)));
        });
        let server_task = tokio::spawn(listener.handle(handle).serve(app.into_make_service()));
        if let Some(address) = listening_handle.listening().await {
            let endpoint = format!("https://{address}/mcp");
            tracing::info!(address = %address, header_timeout_secs = header_timeout.as_secs(), "Streamable HTTPS MCP server ready");
            crate::startup::report_ready("Streamable HTTPS", &endpoint);
        }
        server_task.await.context("HTTPS listener task failed")??;
    } else {
        let handle = axum_server::Handle::new();
        let mut listener = axum_server::bind(config.bind);
        listener
            .http_builder()
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(header_timeout);
        let listening_handle = handle.clone();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown(cancellation).await;
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(30)));
        });
        let server_task = tokio::spawn(listener.handle(handle).serve(app.into_make_service()));
        if let Some(address) = listening_handle.listening().await {
            let endpoint = format!("http://{address}/mcp");
            tracing::info!(address = %address, header_timeout_secs = header_timeout.as_secs(), "Streamable HTTP MCP server ready");
            crate::startup::report_ready("Streamable HTTP", &endpoint);
        }
        server_task.await.context("HTTP listener task failed")??;
    }
    Ok(())
}

struct HttpState {
    auth: AuthPolicy,
    database: Arc<dyn PlomidDatabase>,
    concurrency: Semaphore,
    rate: Mutex<HashMap<String, RateWindow>>,
    rate_limit_per_minute: u32,
    max_request_body_bytes: usize,
    max_sessions: usize,
    sessions: Arc<LocalSessionManager>,
    audit: Arc<AuditLog>,
    metrics: Arc<HttpMetrics>,
    mcp_metrics: MetricsRegistry,
}

struct HttpMetrics {
    requests_total: AtomicU64,
    responses_4xx_total: AtomicU64,
    responses_5xx_total: AtomicU64,
    active_requests: AtomicU64,
    auth_failures_total: AtomicU64,
    rate_limited_total: AtomicU64,
    concurrency_rejected_total: AtomicU64,
    session_rejected_total: AtomicU64,
    duration_buckets: [AtomicU64; DURATION_BUCKETS_MS.len()],
    duration_ms_sum: AtomicU64,
    duration_count: AtomicU64,
}

impl Default for HttpMetrics {
    fn default() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            responses_4xx_total: AtomicU64::new(0),
            responses_5xx_total: AtomicU64::new(0),
            active_requests: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            concurrency_rejected_total: AtomicU64::new(0),
            session_rejected_total: AtomicU64::new(0),
            duration_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            duration_ms_sum: AtomicU64::new(0),
            duration_count: AtomicU64::new(0),
        }
    }
}

impl HttpMetrics {
    /// Record one request duration into the histogram (non-cumulative buckets).
    fn record_duration(&self, elapsed: Duration) {
        let millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.duration_ms_sum.fetch_add(millis, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
        if let Some(index) = DURATION_BUCKETS_MS
            .iter()
            .position(|bound| millis <= *bound)
        {
            self.duration_buckets[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Render Prometheus text format for aggregate HTTP transport metrics,
    /// per-tool MCP metrics, and database pool utilization.
    fn render(
        &self,
        active_sessions: usize,
        tool_metrics: &MetricsRegistry,
        pool_stats: Option<PoolStats>,
    ) -> String {
        let mut body = format!(
            "# TYPE plomid_http_requests_total counter\nplomid_http_requests_total {}\n\
             # TYPE plomid_http_responses_4xx_total counter\nplomid_http_responses_4xx_total {}\n\
             # TYPE plomid_http_responses_5xx_total counter\nplomid_http_responses_5xx_total {}\n\
             # TYPE plomid_http_active_requests gauge\nplomid_http_active_requests {}\n\
             # TYPE plomid_http_auth_failures_total counter\nplomid_http_auth_failures_total {}\n\
             # TYPE plomid_http_rate_limited_total counter\nplomid_http_rate_limited_total {}\n\
             # TYPE plomid_http_concurrency_rejected_total counter\nplomid_http_concurrency_rejected_total {}\n\
             # TYPE plomid_http_session_rejected_total counter\nplomid_http_session_rejected_total {}\n\
             # TYPE plomid_http_sessions gauge\nplomid_http_sessions {}\n\
             # TYPE plomid_http_request_duration_ms histogram\n",
            self.requests_total.load(Ordering::Relaxed),
            self.responses_4xx_total.load(Ordering::Relaxed),
            self.responses_5xx_total.load(Ordering::Relaxed),
            self.active_requests.load(Ordering::Relaxed),
            self.auth_failures_total.load(Ordering::Relaxed),
            self.rate_limited_total.load(Ordering::Relaxed),
            self.concurrency_rejected_total.load(Ordering::Relaxed),
            self.session_rejected_total.load(Ordering::Relaxed),
            active_sessions,
        );
        let mut cumulative = 0u64;
        for (bound, bucket) in DURATION_BUCKETS_MS.iter().zip(self.duration_buckets.iter()) {
            cumulative += bucket.load(Ordering::Relaxed);
            body.push_str(&format!(
                "plomid_http_request_duration_ms_bucket{{le=\"{bound}\"}} {cumulative}\n"
            ));
        }
        let count = self.duration_count.load(Ordering::Relaxed);
        body.push_str(&format!(
            "plomid_http_request_duration_ms_bucket{{le=\"+Inf\"}} {count}\n\
             plomid_http_request_duration_ms_sum {}\n\
             plomid_http_request_duration_ms_count {count}\n",
            self.duration_ms_sum.load(Ordering::Relaxed),
        ));
        body.push_str(&tool_metrics.render());
        if let Some(pool) = pool_stats {
            body.push_str(&format!(
                "# TYPE plomid_database_pool_max_size gauge\nplomid_database_pool_max_size {}\n\
                 # TYPE plomid_database_pool_size gauge\nplomid_database_pool_size {}\n\
                 # TYPE plomid_database_pool_available gauge\nplomid_database_pool_available {}\n\
                 # TYPE plomid_database_pool_waiting gauge\nplomid_database_pool_waiting {}\n",
                pool.max_size, pool.size, pool.available, pool.waiting
            ));
        }
        body
    }
}

struct ActiveRequestGuard {
    metrics: Arc<HttpMetrics>,
    started: Instant,
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        self.metrics.active_requests.fetch_sub(1, Ordering::Relaxed);
        self.metrics.record_duration(self.started.elapsed());
    }
}

struct RateWindow {
    started: Instant,
    requests: u32,
}

fn with_retry_after(status: StatusCode, retry_after_secs: u64, message: &'static str) -> Response {
    let mut response = (status, message).into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_secs));
    response
}

fn too_many_requests(retry_after_secs: u64, message: &'static str) -> Response {
    with_retry_after(StatusCode::TOO_MANY_REQUESTS, retry_after_secs, message)
}

/// New MCP sessions are capped so unauthenticated or abusive clients cannot
/// exhaust memory with unlimited `initialize` calls.
fn session_capacity_exhausted(active: usize, max: usize) -> bool {
    active >= max
}

fn starts_new_session(method: &Method, path: &str, has_session_header: bool) -> bool {
    method == Method::POST && is_mcp_path(path) && !has_session_header
}

async fn authenticate(
    State(state): State<Arc<HttpState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if !is_mcp_path(request.uri().path()) {
        return next.run(request).await;
    }
    let client_certificate = request
        .extensions()
        .get::<ClientCertificate>()
        .map(|certificate| certificate.sha256.clone());
    match state
        .auth
        .authenticate_with_client_cert(request.headers(), client_certificate.as_deref())
    {
        Ok(identity) => {
            tracing::debug!(
                path = %request.uri().path(),
                method = %request.method(),
                "authenticated MCP request"
            );
            let request = match gate_tool_scopes(&state, request, &identity).await {
                Ok(request) => request,
                Err(response) => return *response,
            };
            if !state.allow_rate(&identity.subject).await {
                state
                    .metrics
                    .rate_limited_total
                    .fetch_add(1, Ordering::Relaxed);
                return too_many_requests(60, "rate limit exceeded\n");
            }
            if starts_new_session(
                request.method(),
                request.uri().path(),
                request.headers().contains_key(SESSION_ID_HEADER),
            ) && session_capacity_exhausted(
                state.sessions.sessions.read().await.len(),
                state.max_sessions,
            ) {
                state
                    .metrics
                    .session_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(max_sessions = state.max_sessions, "MCP session cap reached");
                return with_retry_after(
                    StatusCode::SERVICE_UNAVAILABLE,
                    5,
                    "session capacity exhausted\n",
                );
            }
            let permit = match state.concurrency.try_acquire() {
                Ok(permit) => permit,
                Err(_) => {
                    state
                        .metrics
                        .concurrency_rejected_total
                        .fetch_add(1, Ordering::Relaxed);
                    return too_many_requests(1, "request concurrency limit exceeded\n");
                }
            };
            let response = state.auth.scope(identity, next.run(request)).await;
            drop(permit);
            response
        }
        Err(error) if matches!(error.downcast_ref::<AuthError>(), Some(AuthError::Required)) => {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            state.audit.record(&AuditEvent {
                event: "authentication_failed",
                outcome: AuditOutcome::Denied,
                subject: None,
                tenant: None,
                tool: None,
                reason: Some("auth_required"),
                duration_ms: None,
                affected_rows: None,
            });
            (StatusCode::UNAUTHORIZED, "authentication required\n").into_response()
        }
        Err(_) => {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            state.audit.record(&AuditEvent {
                event: "authentication_failed",
                outcome: AuditOutcome::Denied,
                subject: None,
                tenant: None,
                tool: None,
                reason: Some("access_denied"),
                duration_ms: None,
                affected_rows: None,
            });
            (StatusCode::FORBIDDEN, "access denied\n").into_response()
        }
    }
}

fn is_mcp_path(path: &str) -> bool {
    path == "/mcp" || path.starts_with("/mcp/")
}

/// Scope required to invoke a tool, mirroring the per-tool authorization
/// checks in the MCP tool handlers.
fn required_scope_for_tool(name: &str) -> Option<&'static str> {
    match name {
        "plomid.status" | "plomid.capabilities" => Some("mcp:read"),
        "plomid.sql.query" | "plomid.sql.explain" => Some("sql:read"),
        "plomid.sql.execute" => Some("sql:write"),
        "plomid.schema.list_databases"
        | "plomid.schema.list_schemas"
        | "plomid.schema.list_tables"
        | "plomid.schema.describe_table" => Some("schema:read"),
        _ => None,
    }
}

/// First `tools/call` in a JSON-RPC body (single or batched) whose required
/// scope the identity lacks. Malformed bodies are left for the MCP layer.
fn denied_tool_call(body: &[u8], identity: &RequestIdentity) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let messages: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.iter().collect(),
        single => vec![single],
    };
    for message in messages {
        if message.get("method").and_then(serde_json::Value::as_str) != Some("tools/call") {
            continue;
        }
        let Some(name) = message
            .get("params")
            .and_then(|params| params.get("name"))
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let Some(scope) = required_scope_for_tool(name) else {
            continue;
        };
        if !identity
            .scopes
            .iter()
            .any(|candidate| candidate == scope || candidate == "*")
        {
            return Some(name.to_owned());
        }
    }
    None
}

/// Enforce per-tool scopes for `tools/call` posts before dispatch.
///
/// Tool handlers also authorize against the identity captured at service
/// creation; this gate makes the check per-request, so a session established
/// by one identity cannot be reused by another identity to escalate scopes,
/// and enforcement does not depend on task-local propagation into rmcp's
/// spawned session tasks.
async fn gate_tool_scopes(
    state: &HttpState,
    mut request: Request<Body>,
    identity: &RequestIdentity,
) -> Result<Request<Body>, Box<Response>> {
    if request.method() != Method::POST {
        return Ok(request);
    }
    let body = std::mem::take(request.body_mut());
    let bytes = match axum::body::to_bytes(body, state.max_request_body_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return Err(Box::new(
                (StatusCode::PAYLOAD_TOO_LARGE, "request body too large\n").into_response(),
            ));
        }
    };
    let denied = denied_tool_call(&bytes, identity);
    *request.body_mut() = Body::from(bytes);
    if let Some(tool) = denied {
        state
            .metrics
            .auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        state.audit.record(&AuditEvent {
            event: "authorization_failed",
            outcome: AuditOutcome::Denied,
            subject: Some(&identity.subject),
            tenant: identity.tenant.as_deref(),
            tool: Some(&tool),
            reason: Some("missing_scope"),
            duration_ms: None,
            affected_rows: None,
        });
        return Err(Box::new(
            (StatusCode::FORBIDDEN, "access denied\n").into_response(),
        ));
    }
    Ok(request)
}

impl HttpState {
    async fn allow_rate(&self, subject: &str) -> bool {
        let now = Instant::now();
        let mut windows = self.rate.lock().await;
        windows.retain(|_, window| now.duration_since(window.started) < Duration::from_secs(60));
        let window = windows.entry(subject.to_owned()).or_insert(RateWindow {
            started: now,
            requests: 0,
        });
        if now.duration_since(window.started) >= Duration::from_secs(60) {
            window.started = now;
            window.requests = 0;
        }
        if window.requests >= self.rate_limit_per_minute {
            return false;
        }
        window.requests += 1;
        true
    }
}

async fn liveness() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn readiness(database: Arc<dyn PlomidDatabase>) -> impl IntoResponse {
    // Do not expose connection details through the readiness endpoint.
    let ready = tokio::time::timeout(Duration::from_secs(2), database.health())
        .await
        .ok()
        .and_then(Result::ok)
        .is_some_and(|health| health.connected);
    if ready {
        (StatusCode::OK, "ready\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "database unavailable\n")
    }
}

async fn observe(
    State(state): State<Arc<HttpState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let request_id = format!(
        "http-{}",
        state.metrics.requests_total.fetch_add(1, Ordering::Relaxed) + 1
    );
    let started = Instant::now();
    state
        .metrics
        .active_requests
        .fetch_add(1, Ordering::Relaxed);
    let _active_request = ActiveRequestGuard {
        metrics: state.metrics.clone(),
        started,
    };
    let span = tracing::info_span!(
        "http_request",
        request_id = %request_id,
        method = %request.method(),
        path = %request.uri().path()
    );
    let mut response = next.run(request).instrument(span).await;
    if response.status().is_client_error() {
        state
            .metrics
            .responses_4xx_total
            .fetch_add(1, Ordering::Relaxed);
    } else if response.status().is_server_error() {
        state
            .metrics
            .responses_5xx_total
            .fetch_add(1, Ordering::Relaxed);
    }
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn metrics(State(state): State<Arc<HttpState>>) -> impl IntoResponse {
    let active_sessions = state.sessions.sessions.read().await.len();
    let pool_stats = state.database.pool_stats();
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        state
            .metrics
            .render(active_sessions, &state.mcp_metrics, pool_stats),
    )
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn shutdown(cancellation: CancellationToken) {
    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received");
    cancellation.cancel();
}

#[cfg(test)]
#[path = "tests/http.rs"]
mod tests;
