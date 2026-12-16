//
// © 2026 PLOMID Technologies INDIA
//
// MCP tool tests: failure redaction and uncertain-write classification,
// identifier validation, schema policy helpers, and bounded query envelopes.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use plomid_security::{AuthFileConfig, AuthPolicy, AuthTokenConfig};

use super::{backend, enforce_schema_access, filter_schemas, validate_identifier};
use crate::{
    config::{Config, OperatingMode, SecretUrl},
    database::{
        DatabaseHealth, ExecuteRequest, ExecuteResult, PlomidDatabase, QueryRequest, QueryResult,
        TableDescription, TableInfo,
    },
    mcp::McpServer,
};

const SECRET_DIGEST: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";

fn config() -> Config {
    Config {
        database_url: Some(SecretUrl::parse("postgresql://reader@localhost/plomid").unwrap()),
        mode: OperatingMode::ReadOnly,
        log_level: "info".into(),
        bind: "127.0.0.1:8080".parse().unwrap(),
        allowed_hosts: vec!["localhost".into()],
        allowed_origins: Vec::new(),
        max_request_body_bytes: 4 * 1024 * 1024,
        max_rows: 10,
        max_result_bytes: 1024,
        pool_size: 2,
        max_concurrent_queries: 2,
        auth: AuthPolicy::from_file(Default::default(), false).unwrap(),
        http_concurrency: 4,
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

#[derive(Default)]
struct MockDatabase {
    query: Mutex<Option<QueryResult>>,
    query_error: Mutex<Option<String>>,
    last_query: Mutex<Option<QueryRequest>>,
    databases: Mutex<Vec<String>>,
    schemas: Mutex<Vec<String>>,
    tables: Mutex<Vec<TableInfo>>,
}

#[async_trait::async_trait]
impl PlomidDatabase for MockDatabase {
    async fn health(&self) -> anyhow::Result<DatabaseHealth> {
        Ok(DatabaseHealth {
            connected: true,
            server_version: Some("test".into()),
        })
    }

    async fn query(&self, request: QueryRequest) -> anyhow::Result<QueryResult> {
        *self.last_query.lock().expect("lock") = Some(request);
        if let Some(error) = self.query_error.lock().expect("lock").clone() {
            anyhow::bail!("{error}");
        }
        Ok(self
            .query
            .lock()
            .expect("lock")
            .clone()
            .unwrap_or(QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            }))
    }

    async fn execute(&self, _request: ExecuteRequest) -> anyhow::Result<ExecuteResult> {
        Ok(ExecuteResult {
            affected_rows: 1,
            committed: true,
        })
    }

    async fn list_databases(&self) -> anyhow::Result<Vec<String>> {
        Ok(self.databases.lock().expect("lock").clone())
    }

    async fn list_schemas(&self) -> anyhow::Result<Vec<String>> {
        Ok(self.schemas.lock().expect("lock").clone())
    }

    async fn list_tables(&self, _schema: Option<String>) -> anyhow::Result<Vec<TableInfo>> {
        Ok(self.tables.lock().expect("lock").clone())
    }

    async fn describe_table(
        &self,
        _schema: String,
        _table: String,
    ) -> anyhow::Result<TableDescription> {
        anyhow::bail!("not implemented in mock")
    }
}

#[tokio::test]
async fn schema_list_tools_return_structured_objects() {
    let database = Arc::new(MockDatabase::default());
    *database.databases.lock().expect("lock") = vec!["plomid".into()];
    *database.schemas.lock().expect("lock") = vec!["public".into(), "information_schema".into()];
    *database.tables.lock().expect("lock") = vec![TableInfo {
        schema: "public".into(),
        name: "items".into(),
        kind: "table".into(),
    }];
    let server = McpServer::with_database(config(), database).expect("server");

    let databases = server
        .list_databases()
        .await
        .expect("list databases")
        .structured_content
        .expect("structured databases");
    assert_eq!(databases, serde_json::json!({"databases": ["plomid"]}));

    let schemas = server
        .list_schemas()
        .await
        .expect("list schemas")
        .structured_content
        .expect("structured schemas");
    assert_eq!(
        schemas,
        serde_json::json!({"schemas": ["public", "information_schema"]})
    );

    let tables = server
        .list_tables(rmcp::handler::server::wrapper::Parameters(
            crate::mcp::contracts::SchemaRequest {
                schema: Some("public".into()),
            },
        ))
        .await
        .expect("list tables")
        .structured_content
        .expect("structured tables");
    assert_eq!(
        tables,
        serde_json::json!({"tables": [{"schema": "public", "name": "items", "kind": "table"}]})
    );
}

#[test]
fn backend_errors_do_not_return_backend_supplied_details() {
    let error = backend("password=synthetic-secret; SQL: SELECT * FROM private.customers");
    assert_eq!(
        error.message,
        "BACKEND_UNAVAILABLE: database operation failed"
    );
    assert!(!error.message.contains("synthetic-secret"));
    assert!(!error.message.contains("private.customers"));
}

#[test]
fn uncertain_write_commit_is_reported_separately_without_details() {
    let error = backend(
        "controlled-write commit timed out; outcome may be uncertain: password=synthetic-secret",
    );
    assert!(error.message.starts_with("WRITE_OUTCOME_UNCERTAIN:"));
    assert!(error.message.contains("verify database state"));
    assert!(!error.message.contains("synthetic-secret"));
}

#[test]
fn identifier_validation_rejects_empty_oversized_and_control_characters() {
    assert!(validate_identifier("public", "schema").is_ok());
    assert!(validate_identifier("", "schema").is_err());
    assert!(validate_identifier(&"x".repeat(257), "table").is_err());
    assert!(validate_identifier("bad\nname", "table").is_err());
}

#[test]
fn schema_filtering_and_access_enforcement_honor_identity_allowlist() {
    let policy = AuthPolicy::from_file(
        AuthFileConfig {
            required: Some(true),
            tokens: Some(vec![AuthTokenConfig {
                token_sha256: SECRET_DIGEST.into(),
                subject: "agent".into(),
                tenant: Some("tenant-a".into()),
                scopes: vec!["schema:read".into()],
                schemas: vec!["tenant_a".into()],
            }]),
            oidc: None,
            mtls_clients: None,
        },
        false,
    )
    .expect("policy");
    let identity = {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            axum::http::HeaderValue::from_static("Bearer secret"),
        );
        policy.authenticate(&headers).expect("identity")
    };

    let filtered = block_on(policy.scope(identity.clone(), async {
        filter_schemas(vec!["public".into(), "tenant_a".into(), "tenant_b".into()])
    }));
    assert_eq!(filtered, vec!["tenant_a"]);

    let allowed = block_on(policy.scope(identity.clone(), async {
        enforce_schema_access("tenant_a").is_ok()
    }));
    assert!(allowed);
    let denied =
        block_on(policy.scope(identity, async { enforce_schema_access("public").is_err() }));
    assert!(denied);
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(future)
}

#[tokio::test]
async fn execute_query_envelopes_bounded_results_and_passes_request_limits() {
    let database = Arc::new(MockDatabase::default());
    *database.query.lock().expect("lock") = Some(QueryResult {
        columns: vec!["answer".into()],
        rows: vec![vec![serde_json::json!(42)]],
        truncated: true,
        warnings: vec!["compat warning".into()],
    });
    let server = McpServer::with_database(config(), database.clone()).expect("server");
    let response = server
        .execute_query(QueryRequest {
            sql: "SELECT 1 AS answer".into(),
            parameters: Vec::new(),
            row_limit: 10,
            timeout: Duration::from_secs(1),
            max_result_bytes: 1024,
            allowed_schemas: vec!["tenant_a".into()],
        })
        .await
        .expect("query response");
    let structured = response.structured_content.expect("structured content");
    assert_eq!(structured["schema_version"], "1");
    assert_eq!(structured["data"]["rows"][0][0], 42);
    assert_eq!(structured["meta"]["truncated"], true);
    assert!(
        structured["meta"]["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|warning| warning == "compat warning")
    );
    assert_eq!(structured["meta"]["retryable"], false);
}

#[tokio::test]
async fn execute_query_maps_backend_failures_without_leaking_details() {
    let database = Arc::new(MockDatabase::default());
    *database.query_error.lock().expect("lock") =
        Some("password=synthetic-secret; relation private.customers".into());
    let server = McpServer::with_database(config(), database).expect("server");
    let error = server
        .execute_query(QueryRequest {
            sql: "SELECT 1".into(),
            parameters: Vec::new(),
            row_limit: 1,
            timeout: Duration::from_secs(1),
            max_result_bytes: 64,
            allowed_schemas: Vec::new(),
        })
        .await
        .expect_err("backend error");
    assert_eq!(
        error.message,
        "BACKEND_UNAVAILABLE: database operation failed"
    );
    assert!(!error.message.contains("synthetic-secret"));
}
