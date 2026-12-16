//
// © 2026 PLOMID Technologies INDIA
// Licensed under the Apache License, Version 2.0.
//
// Structured, secret-free audit events. Events are always emitted through the
// `plomid_audit` tracing target and, when configured, appended as JSON lines
// to a dedicated file. SQL text, parameters, tokens, rows, and raw errors are
// never accepted by this API.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result};
use serde::Serialize;

#[derive(Debug, Clone, Copy)]
pub enum AuditOutcome {
    Success,
    Error,
    Denied,
}

impl AuditOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error => "error",
            Self::Denied => "denied",
        }
    }
}

#[derive(Debug, Serialize)]
struct AuditLine<'a> {
    schema_version: &'static str,
    timestamp: String,
    event: &'a str,
    outcome: &'static str,
    subject: Option<&'a str>,
    tenant: Option<&'a str>,
    tool: Option<&'a str>,
    reason: Option<&'a str>,
    duration_ms: Option<u64>,
    affected_rows: Option<u64>,
}

#[derive(Debug)]
pub struct AuditEvent<'a> {
    pub event: &'a str,
    pub outcome: AuditOutcome,
    pub subject: Option<&'a str>,
    pub tenant: Option<&'a str>,
    pub tool: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub duration_ms: Option<u64>,
    pub affected_rows: Option<u64>,
}

pub struct AuditLog {
    path: Option<PathBuf>,
    file: Mutex<Option<std::fs::File>>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditLog")
            .field("path", &self.path)
            .finish()
    }
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>) -> Result<Self> {
        let file = match &path {
            Some(path) => Some(open_audit_file(path)?),
            None => None,
        };
        Ok(Self {
            path,
            file: Mutex::new(file),
        })
    }

    pub fn record(&self, event: &AuditEvent<'_>) {
        let line = AuditLine {
            schema_version: "1",
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            event: event.event,
            outcome: event.outcome.as_str(),
            subject: event.subject,
            tenant: event.tenant,
            tool: event.tool,
            reason: event.reason,
            duration_ms: event.duration_ms,
            affected_rows: event.affected_rows,
        };
        let Ok(encoded) = serde_json::to_string(&line) else {
            tracing::warn!(target: "plomid_audit", "failed to encode audit event");
            return;
        };
        tracing::info!(target: "plomid_audit", "{encoded}");
        if self.path.is_none() {
            return;
        }
        let mut guard = match self.file.lock() {
            Ok(guard) => guard,
            Err(_) => {
                tracing::warn!(target: "plomid_audit", "audit log lock poisoned");
                return;
            }
        };
        if let Some(file) = guard.as_mut() {
            let result = file
                .write_all(encoded.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.flush());
            if let Err(error) = result {
                tracing::warn!(
                    target: "plomid_audit",
                    error = %error,
                    "failed to append audit event"
                );
            }
        }
    }
}

fn open_audit_file(path: &Path) -> Result<std::fs::File> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("cannot create directory for {}", path.display()))?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("cannot open audit log {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::{AuditEvent, AuditLog, AuditOutcome};
    use tempfile::tempdir;

    #[test]
    fn audit_file_is_jsonl_and_never_accepts_secret_fields() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("logs/audit.jsonl");
        let audit = AuditLog::new(Some(path.clone())).expect("audit log");
        audit.record(&AuditEvent {
            event: "tool_call",
            outcome: AuditOutcome::Success,
            subject: Some("agent"),
            tenant: Some("tenant-a"),
            tool: Some("plomid.sql.query"),
            reason: None,
            duration_ms: Some(12),
            affected_rows: None,
        });
        audit.record(&AuditEvent {
            event: "write_committed",
            outcome: AuditOutcome::Success,
            subject: Some("agent"),
            tenant: None,
            tool: Some("plomid.sql.execute"),
            reason: None,
            duration_ms: Some(4),
            affected_rows: Some(1),
        });
        let contents = std::fs::read_to_string(path).expect("read");
        let lines = contents.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let value: serde_json::Value = serde_json::from_str(line).expect("json line");
            assert_eq!(value["schema_version"], "1");
            assert!(value["timestamp"].is_string());
        }
        let first: serde_json::Value =
            serde_json::from_str(contents.lines().next().unwrap()).unwrap();
        assert_eq!(first["event"], "tool_call");
        assert_eq!(first["subject"], "agent");
        assert_eq!(first["tool"], "plomid.sql.query");
        assert_eq!(first["outcome"], "success");
    }
}
