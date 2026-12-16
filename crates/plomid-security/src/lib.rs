//
// © 2026 PLOMID Technologies INDIA
//
// PLOMID — Platform for Modern Intelligence and Data
//
// Author: Sainath Sapa
// Email: info.djsai@gmail.com
// GitHub: https://github.com/plomid
// Organization: https://github.com/plomid
//
// Licensed under the Apache License, Version 2.0.
//
// Authentication policy, bearer-token identity, scope checks, and
// request-scoped tenant/schema context shared by every PLOMID transport.

use std::collections::HashMap;
use std::fmt;

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFileConfig {
    pub required: Option<bool>,
    pub tokens: Option<Vec<AuthTokenConfig>>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthTokenConfig {
    pub token_sha256: String,
    pub subject: String,
    pub tenant: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub schemas: Vec<String>,
}

#[derive(Clone)]
pub struct AuthPolicy {
    pub required: bool,
    tokens: HashMap<String, AuthIdentity>,
}

impl fmt::Debug for AuthPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthPolicy")
            .field("required", &self.required)
            .field(
                "tokens",
                &format_args!("<{} redacted credential entries>", self.tokens.len()),
            )
            .finish()
    }
}

/// Stable authentication failure categories shared by HTTP middleware and
/// tool authorization checks. Error text never includes presented credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    Required,
    AccessDenied,
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Required => formatter.write_str("AUTH_REQUIRED"),
            Self::AccessDenied => formatter.write_str("ACCESS_DENIED"),
        }
    }
}

impl std::error::Error for AuthError {}

#[derive(Clone, Debug)]
pub struct AuthIdentity {
    pub subject: String,
    pub tenant: Option<String>,
    pub scopes: Vec<String>,
    pub schemas: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RequestIdentity {
    pub subject: String,
    pub tenant: Option<String>,
    pub scopes: Vec<String>,
    pub schemas: Vec<String>,
}

/// Return the identity attached to the current authenticated request.
pub fn current_identity() -> Option<RequestIdentity> {
    REQUEST_IDENTITY
        .try_with(|identity| identity.clone())
        .ok()
        .flatten()
}

tokio::task_local! {
    static REQUEST_IDENTITY: Option<RequestIdentity>;
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left_byte, right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

impl AuthPolicy {
    pub fn verify_token_digest(token: &str, expected_digest: &str) -> bool {
        let expected = expected_digest.trim().to_ascii_lowercase();
        let actual = hex_digest(token.as_bytes());
        constant_time_eq(actual.as_bytes(), expected.as_bytes())
    }

    pub fn from_file(config: AuthFileConfig, default_required: bool) -> anyhow::Result<Self> {
        let required = config.required.unwrap_or(default_required);
        let mut tokens = HashMap::new();
        for token in config.tokens.unwrap_or_default() {
            let hash = token.token_sha256.trim().to_ascii_lowercase();
            if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                anyhow::bail!(
                    "auth token_sha256 must be a 64-character hexadecimal SHA-256 digest"
                );
            }
            if token.subject.trim().is_empty() {
                anyhow::bail!("auth token subject must not be empty");
            }
            if token.scopes.iter().any(|scope| scope.trim().is_empty()) {
                anyhow::bail!("auth token scopes must not contain empty entries");
            }
            if token.schemas.iter().any(|schema| schema.trim().is_empty()) {
                anyhow::bail!("auth token schema allowlists must not contain empty entries");
            }
            if tokens
                .insert(
                    hash,
                    AuthIdentity {
                        subject: token.subject,
                        tenant: token.tenant,
                        scopes: token.scopes,
                        schemas: token.schemas,
                    },
                )
                .is_some()
            {
                anyhow::bail!("duplicate auth token digest");
            }
        }
        if required && tokens.is_empty() {
            anyhow::bail!("HTTP authentication is required but no auth tokens are configured");
        }
        Ok(Self { required, tokens })
    }

    pub fn authenticate(&self, headers: &HeaderMap) -> anyhow::Result<RequestIdentity> {
        let Some(header) = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
        else {
            if self.required {
                return Err(AuthError::Required.into());
            }
            return Ok(RequestIdentity {
                subject: "local-anonymous".into(),
                tenant: None,
                scopes: vec!["mcp:read".into(), "sql:read".into(), "schema:read".into()],
                schemas: Vec::new(),
            });
        };
        let Some((scheme, token)) = header.split_once(' ') else {
            return Err(AuthError::Required.into());
        };
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(AuthError::Required.into());
        }
        let digest = hex_digest(token.as_bytes());
        let identity = self
            .tokens
            .get(&digest)
            .ok_or_else(|| anyhow::anyhow!(AuthError::AccessDenied))?;
        Ok(RequestIdentity {
            subject: identity.subject.clone(),
            tenant: identity.tenant.clone(),
            scopes: identity.scopes.clone(),
            schemas: identity.schemas.clone(),
        })
    }

    pub fn authorize(scope: &str) -> anyhow::Result<()> {
        if let Ok(identity) = REQUEST_IDENTITY.try_with(|identity| identity.clone()) {
            let identity = identity.ok_or_else(|| anyhow::anyhow!(AuthError::Required))?;
            if !identity
                .scopes
                .iter()
                .any(|candidate| candidate == scope || candidate == "*")
            {
                anyhow::bail!(AuthError::AccessDenied);
            }
        }
        Ok(())
    }

    pub async fn scope<F, T>(&self, identity: RequestIdentity, operation: F) -> T
    where
        F: std::future::Future<Output = T> + Send,
        T: Send,
    {
        REQUEST_IDENTITY.scope(Some(identity), operation).await
    }
}

fn hex_digest(value: &[u8]) -> String {
    Sha256::digest(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
#[path = "tests/auth.rs"]
mod tests;
