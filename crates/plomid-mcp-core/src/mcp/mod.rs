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
// MCP server composition, backend lifecycle, write idempotency,
// and protocol-level instructions for safe PLOMID operations.

mod contracts;
mod tools;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use plomid_security::RequestIdentity;
use rmcp::{
    ServerHandler,
    handler::server::router::tool::ToolRouter,
    model::{Implementation, PromptMessage, Role, ServerCapabilities, ServerConfig},
    prompt, prompt_handler, prompt_router, tool_handler,
};

use crate::{
    audit::{AuditEvent, AuditLog, AuditOutcome},
    config::{Config, SharedConfig},
    database::{DatabaseHealth, PlomidDatabase, PlomidSqlDatabase, UnconfiguredDatabase},
    metrics::MetricsRegistry,
    write_idempotency::WriteIdempotencyStore,
};

pub use contracts::StatusResponse;

const INSTRUCTIONS: &str = "Workflow: first call plomid.capabilities and inspect feature_domains, then use plomid.sql.query for bounded read-only queries and plomid.sql.explain for query plans. Read-only is the default safety mode; never attempt mutations unless an explicitly authorized mutation tool is advertised.";

#[derive(Clone)]
pub struct McpServer {
    pub(crate) config: SharedConfig,
    pub(crate) database: Arc<dyn PlomidDatabase>,
    pub(crate) audit: Arc<AuditLog>,
    pub(crate) metrics: MetricsRegistry,
    /// Identity captured by the HTTP transport when this server instance was
    /// created for a request/session. Tool execution may run on spawned
    /// tasks that do not inherit tokio task-locals, so handlers must prefer
    /// this captured identity over the task-local fallback.
    request_identity: Option<RequestIdentity>,
    /// Fail closed on a missing identity. Set for HTTP-served instances,
    /// where authentication always yields an identity before dispatch;
    /// never set for STDIO, which has no bearer identity layer.
    identity_required: bool,
    write_idempotency: Arc<WriteIdempotencyStore>,
    tool_router: ToolRouter<Self>,
    prompt_router: rmcp::handler::server::router::prompt::PromptRouter<Self>,
}

impl McpServer {
    pub fn new(config: Config) -> Result<Self> {
        let database: Arc<dyn PlomidDatabase> = match config.database_url.as_ref() {
            Some(url) => Arc::new(PlomidSqlDatabase::new(
                url,
                config.pool_size,
                config.max_concurrent_queries,
            )?),
            None => Arc::new(UnconfiguredDatabase::new()),
        };
        Self::with_database(config, database)
    }

    pub fn with_database(config: Config, database: Arc<dyn PlomidDatabase>) -> Result<Self> {
        let mut tool_router = Self::tool_router();
        if config.mode != crate::config::OperatingMode::ControlledWrite || !config.write_enabled {
            tool_router.disable_route("plomid.sql.execute");
        }
        let audit = Arc::new(AuditLog::new(config.audit_log_path.clone())?);
        let write_idempotency = Arc::new(WriteIdempotencyStore::new(
            config.write_idempotency_path.clone(),
        )?);
        Ok(Self {
            config: Arc::new(config),
            database,
            audit,
            metrics: MetricsRegistry::default(),
            request_identity: None,
            identity_required: false,
            write_idempotency,
            tool_router,
            prompt_router: Self::prompt_router(),
        })
    }

    pub async fn database_health(&self) -> Result<DatabaseHealth> {
        self.database.health().await
    }

    /// Bind the identity authenticated for this HTTP request/session, and
    /// require an identity for every tool call on this instance.
    pub fn with_http_identity(mut self, identity: Option<RequestIdentity>) -> Self {
        self.request_identity = identity;
        self.identity_required = true;
        self
    }

    /// Identity effective for tool execution: the HTTP-captured identity
    /// when present, otherwise the task-local identity (STDIO tests and
    /// in-process callers that scope a request identity explicitly).
    pub(crate) fn effective_identity(&self) -> Option<RequestIdentity> {
        self.request_identity
            .clone()
            .or_else(plomid_security::current_identity)
    }

    pub(crate) fn authorize_tool(&self, scope: &str) -> Result<()> {
        plomid_security::AuthPolicy::authorize_identity(
            &self.effective_identity(),
            scope,
            self.identity_required,
        )
    }

    pub(crate) fn claim_write(&self, key: &str, ttl: Duration) -> Result<bool> {
        self.write_idempotency.claim(key, ttl)
    }

    pub(crate) fn record_tool_result(
        &self,
        tool: &'static str,
        started: Instant,
        result: &Result<rmcp::model::CallToolResult, rmcp::ErrorData>,
    ) {
        let success = result
            .as_ref()
            .map(|response| response.is_error != Some(true))
            .unwrap_or(false);
        let elapsed = started.elapsed();
        self.metrics.record_tool(tool, success, elapsed);
        let identity = self.effective_identity();
        let (outcome, reason) = match result {
            Ok(_) => (AuditOutcome::Success, None),
            Err(error) => (
                AuditOutcome::Error,
                Some(classify_audit_error(&error.message)),
            ),
        };
        self.audit.record(&AuditEvent {
            event: "tool_call",
            outcome,
            subject: identity.as_ref().map(|identity| identity.subject.as_str()),
            tenant: identity
                .as_ref()
                .and_then(|identity| identity.tenant.as_deref()),
            tool: Some(tool),
            reason,
            duration_ms: u64::try_from(elapsed.as_millis()).ok(),
            affected_rows: None,
        });
    }
}

fn classify_audit_error(message: &str) -> &'static str {
    let message = message.to_ascii_lowercase();
    if message.contains("idempotency") {
        "idempotency_conflict"
    } else if message.contains("outcome") {
        "write_outcome_uncertain"
    } else if message.contains("approval") {
        "write_approval_denied"
    } else if message.contains("schema") || message.contains("relation") {
        "schema_policy_denied"
    } else if message.contains("disabled") {
        "write_disabled"
    } else if message.contains("not permitted") || message.contains("read-only") {
        "sql_policy_denied"
    } else if message.contains("input")
        || message.contains("invalid")
        || message.contains("required")
        || message.contains("must")
        || message.contains("exceeds")
        || message.contains("too many")
        || message.contains("parameter")
        || message.contains("timeout")
        || message.contains("row_limit")
    {
        "invalid_input"
    } else if message.contains("backend") || message.contains("database") {
        "backend_unavailable"
    } else {
        "error"
    }
}

#[prompt_handler(router = self.prompt_router)]
#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .build(),
        )
        .with_server_info(Implementation::new("plomid-mcp", env!("CARGO_PKG_VERSION")))
        .with_instructions(INSTRUCTIONS)
    }
}

#[prompt_router]
impl McpServer {
    /// Describe the safe, read-only PLOMID query workflow.
    #[prompt(
        name = "plomid.safe-query-workflow",
        description = "Guide an MCP client through safe PLOMID schema discovery and bounded read-only querying."
    )]
    async fn safe_query_workflow(&self) -> Vec<PromptMessage> {
        vec![PromptMessage::new_text(
            Role::User,
            "Use plomid.capabilities first. Discover only authorized schemas and tables, bind all values as query parameters, keep SQL to one read-only statement, and honor the server's row, byte, and execution-time limits. Never infer that a timed-out mutation did not commit. Do not attempt writes unless an explicitly authorized write tool is advertised.",
        )]
    }
}

#[cfg(test)]
#[path = "tests/server.rs"]
mod tests;
