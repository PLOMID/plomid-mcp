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
// Authentication policy, bearer/OIDC/mTLS identity, scope checks, and
// request-scoped tenant/schema context shared by every PLOMID transport.

use std::{collections::HashMap, fmt, path::PathBuf, sync::RwLock, time::Duration};

use axum::http::HeaderMap;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFileConfig {
    pub required: Option<bool>,
    pub tokens: Option<Vec<AuthTokenConfig>>,
    pub oidc: Option<OidcFileConfig>,
    pub mtls_clients: Option<Vec<AuthMtlsClientConfig>>,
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

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthMtlsClientConfig {
    pub cert_sha256: String,
    pub subject: String,
    pub tenant: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub schemas: Vec<String>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcFileConfig {
    pub issuer: String,
    pub audience: Option<String>,
    pub jwks_url: Option<String>,
    pub jwks_path: Option<PathBuf>,
    #[serde(default = "default_oidc_algorithms")]
    pub algorithms: Vec<String>,
    #[serde(default)]
    pub required_scopes: Vec<String>,
    #[serde(default = "default_scope_claim")]
    pub scope_claim: String,
    #[serde(default = "default_schemas_claim")]
    pub schemas_claim: String,
    #[serde(default = "default_tenant_claim")]
    pub tenant_claim: String,
    #[serde(default = "default_jwks_refresh_secs")]
    pub jwks_refresh_secs: u64,
}

fn default_oidc_algorithms() -> Vec<String> {
    vec!["RS256".into()]
}

fn default_scope_claim() -> String {
    "scope".into()
}

fn default_schemas_claim() -> String {
    "schemas".into()
}

fn default_tenant_claim() -> String {
    "tenant".into()
}

fn default_jwks_refresh_secs() -> u64 {
    300
}

#[derive(Clone)]
struct OidcKey {
    kid: Option<String>,
    key: DecodingKey,
}

struct OidcVerifier {
    issuer: String,
    audience: Option<String>,
    jwks_url: Option<String>,
    jwks_path: Option<PathBuf>,
    algorithms: Vec<Algorithm>,
    required_scopes: Vec<String>,
    scope_claim: String,
    schemas_claim: String,
    tenant_claim: String,
    refresh_secs: u64,
    keys: RwLock<Vec<OidcKey>>,
    client: reqwest::Client,
}

impl fmt::Debug for OidcVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcVerifier")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("algorithms", &self.algorithms)
            .field(
                "keys",
                &format_args!(
                    "<{} redacted key entries>",
                    self.keys.read().map(|keys| keys.len()).unwrap_or(0)
                ),
            )
            .finish()
    }
}

impl OidcVerifier {
    fn from_file(config: OidcFileConfig) -> anyhow::Result<Self> {
        let issuer = config.issuer.trim().to_owned();
        if issuer.is_empty() {
            anyhow::bail!("oidc issuer must not be empty");
        }
        if config.jwks_url.is_some() == config.jwks_path.is_some() {
            anyhow::bail!("oidc requires exactly one of jwks_url or jwks_path");
        }
        if let Some(url) = &config.jwks_url {
            let parsed = url::validate_oidc_url(url)?;
            if parsed.scheme() != "https" && !is_loopback_url(&parsed) {
                anyhow::bail!("oidc jwks_url must use https outside loopback");
            }
        }
        let algorithms = config
            .algorithms
            .iter()
            .map(|algorithm| parse_algorithm(algorithm))
            .collect::<anyhow::Result<Vec<_>>>()?;
        if algorithms.is_empty() {
            anyhow::bail!("oidc requires at least one JWT algorithm");
        }
        if config
            .required_scopes
            .iter()
            .any(|scope| scope.trim().is_empty())
        {
            anyhow::bail!("oidc required_scopes must not contain empty entries");
        }
        if config.scope_claim.trim().is_empty()
            || config.schemas_claim.trim().is_empty()
            || config.tenant_claim.trim().is_empty()
        {
            anyhow::bail!("oidc claim names must not be empty");
        }
        if config.jwks_refresh_secs == 0 || config.jwks_refresh_secs > 86_400 {
            anyhow::bail!("oidc jwks_refresh_secs must be between 1 and 86400");
        }
        let verifier = Self {
            issuer,
            audience: config.audience,
            jwks_url: config.jwks_url,
            jwks_path: config.jwks_path,
            algorithms,
            required_scopes: config.required_scopes,
            scope_claim: config.scope_claim,
            schemas_claim: config.schemas_claim,
            tenant_claim: config.tenant_claim,
            refresh_secs: config.jwks_refresh_secs,
            keys: RwLock::new(Vec::new()),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()?,
        };
        if let Some(path) = &verifier.jwks_path {
            verifier.load_from_path(path)?;
        }
        Ok(verifier)
    }

    fn refresh_interval(&self) -> Duration {
        Duration::from_secs(self.refresh_secs)
    }

    fn load_from_path(&self, path: &PathBuf) -> anyhow::Result<()> {
        let contents = std::fs::read_to_string(path)
            .map_err(|error| anyhow::anyhow!("cannot read oidc jwks file: {error}"))?;
        let set: JwkSet = serde_json::from_str(&contents)
            .map_err(|_| anyhow::anyhow!("oidc jwks file is not a valid JWK set"))?;
        let keys = self.parse_keys(set)?;
        *self
            .keys
            .write()
            .map_err(|_| anyhow::anyhow!("oidc key store lock poisoned"))? = keys;
        Ok(())
    }

    fn parse_keys(&self, set: JwkSet) -> anyhow::Result<Vec<OidcKey>> {
        let keys = set
            .keys
            .iter()
            .filter_map(|jwk| {
                DecodingKey::from_jwk(jwk).ok().map(|key| OidcKey {
                    kid: jwk.common.key_id.clone(),
                    key,
                })
            })
            .collect::<Vec<_>>();
        if keys.is_empty() {
            anyhow::bail!("oidc jwks contains no usable verification keys");
        }
        Ok(keys)
    }

    async fn refresh(&self) -> anyhow::Result<()> {
        if let Some(path) = &self.jwks_path {
            return self.load_from_path(path);
        }
        let Some(url) = &self.jwks_url else {
            return Ok(());
        };
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("failed to fetch oidc jwks"))?;
        if !response.status().is_success() {
            anyhow::bail!("oidc jwks endpoint returned {}", response.status());
        }
        let set: JwkSet = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("oidc jwks response is not a valid JWK set"))?;
        let keys = self.parse_keys(set)?;
        *self
            .keys
            .write()
            .map_err(|_| anyhow::anyhow!("oidc key store lock poisoned"))? = keys;
        Ok(())
    }

    fn verify(&self, token: &str) -> anyhow::Result<AuthIdentity> {
        let header =
            decode_header(token).map_err(|_| anyhow::anyhow!("invalid OIDC token header"))?;
        if !self.algorithms.contains(&header.alg) {
            anyhow::bail!("OIDC token algorithm is not allowed");
        }
        let keys = self
            .keys
            .read()
            .map_err(|_| anyhow::anyhow!("oidc key store lock poisoned"))?;
        let candidates = keys
            .iter()
            .filter(|key| match (&header.kid, &key.kid) {
                (Some(kid), Some(key_kid)) => kid == key_kid,
                (Some(_), None) => false,
                (None, _) => true,
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            anyhow::bail!("OIDC token key id is not known");
        }
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.issuer]);
        if let Some(audience) = &self.audience {
            validation.set_audience(&[audience]);
        } else {
            validation.validate_aud = false;
        }
        let mut claims = None;
        for candidate in candidates {
            if let Ok(data) = decode::<serde_json::Value>(token, &candidate.key, &validation) {
                claims = Some(data.claims);
                break;
            }
        }
        let claims = claims.ok_or_else(|| anyhow::anyhow!("OIDC token verification failed"))?;
        let subject = claims
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|subject| !subject.is_empty())
            .ok_or_else(|| anyhow::anyhow!("OIDC token subject is missing"))?
            .to_owned();
        let scopes = claim_strings(claims.get(&self.scope_claim), true);
        if self
            .required_scopes
            .iter()
            .any(|required| !scopes.iter().any(|scope| scope == required))
        {
            anyhow::bail!("OIDC token lacks a required scope");
        }
        let schemas = claim_strings(claims.get(&self.schemas_claim), true);
        let tenant = claims
            .get(&self.tenant_claim)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        Ok(AuthIdentity {
            subject,
            tenant,
            scopes,
            schemas,
        })
    }
}

fn claim_strings(value: Option<&serde_json::Value>, split_whitespace: bool) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    match value {
        serde_json::Value::String(text) => {
            if split_whitespace {
                text.split_whitespace().map(str::to_owned).collect()
            } else if text.trim().is_empty() {
                Vec::new()
            } else {
                vec![text.to_owned()]
            }
        }
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_owned)
            .filter(|item| !item.trim().is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_algorithm(value: &str) -> anyhow::Result<Algorithm> {
    match value.trim().to_ascii_uppercase().as_str() {
        "HS256" => Ok(Algorithm::HS256),
        "HS384" => Ok(Algorithm::HS384),
        "HS512" => Ok(Algorithm::HS512),
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        "PS256" => Ok(Algorithm::PS256),
        "PS384" => Ok(Algorithm::PS384),
        "PS512" => Ok(Algorithm::PS512),
        "EDDSA" => Ok(Algorithm::EdDSA),
        other => anyhow::bail!("unsupported OIDC JWT algorithm `{other}`"),
    }
}

fn is_loopback_url(url: &reqwest::Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1"))
}

mod url {
    pub fn validate_oidc_url(value: &str) -> anyhow::Result<reqwest::Url> {
        let parsed = reqwest::Url::parse(value.trim())
            .map_err(|_| anyhow::anyhow!("oidc jwks_url is not a valid URL"))?;
        if parsed.host_str().is_none() {
            anyhow::bail!("oidc jwks_url must include a host");
        }
        Ok(parsed)
    }
}

#[derive(Clone)]
pub struct AuthPolicy {
    pub required: bool,
    tokens: HashMap<String, AuthIdentity>,
    mtls_identities: HashMap<String, AuthIdentity>,
    oidc: Option<std::sync::Arc<OidcVerifier>>,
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
            .field(
                "mtls_identities",
                &format_args!(
                    "<{} redacted certificate entries>",
                    self.mtls_identities.len()
                ),
            )
            .field("oidc", &self.oidc)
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

pub fn hex_digest(value: &[u8]) -> String {
    Sha256::digest(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn validate_identity_fields(
    subject: &str,
    scopes: &[String],
    schemas: &[String],
) -> anyhow::Result<()> {
    if subject.trim().is_empty() {
        anyhow::bail!("auth subject must not be empty");
    }
    if scopes.iter().any(|scope| scope.trim().is_empty()) {
        anyhow::bail!("auth scopes must not contain empty entries");
    }
    if schemas.iter().any(|schema| schema.trim().is_empty()) {
        anyhow::bail!("auth schema allowlists must not contain empty entries");
    }
    Ok(())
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
            validate_identity_fields(&token.subject, &token.scopes, &token.schemas)?;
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
        let mut mtls_identities = HashMap::new();
        for client in config.mtls_clients.unwrap_or_default() {
            let fingerprint = client.cert_sha256.trim().to_ascii_lowercase();
            if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                anyhow::bail!("mTLS cert_sha256 must be a 64-character hexadecimal SHA-256 digest");
            }
            validate_identity_fields(&client.subject, &client.scopes, &client.schemas)?;
            if mtls_identities
                .insert(
                    fingerprint,
                    AuthIdentity {
                        subject: client.subject,
                        tenant: client.tenant,
                        scopes: client.scopes,
                        schemas: client.schemas,
                    },
                )
                .is_some()
            {
                anyhow::bail!("duplicate mTLS certificate digest");
            }
        }
        let oidc = config
            .oidc
            .map(OidcVerifier::from_file)
            .transpose()?
            .map(std::sync::Arc::new);
        if required && tokens.is_empty() && mtls_identities.is_empty() && oidc.is_none() {
            anyhow::bail!("HTTP authentication is required but no auth credentials are configured");
        }
        Ok(Self {
            required,
            tokens,
            mtls_identities,
            oidc,
        })
    }

    pub fn has_oidc(&self) -> bool {
        self.oidc.is_some()
    }

    pub fn oidc_refresh_interval(&self) -> Option<Duration> {
        self.oidc.as_ref().map(|oidc| oidc.refresh_interval())
    }

    /// Refresh OIDC signing keys from the configured JWKS URL or file.
    pub async fn refresh_oidc(&self) -> anyhow::Result<()> {
        match &self.oidc {
            Some(oidc) => oidc.refresh().await,
            None => Ok(()),
        }
    }

    pub fn authenticate(&self, headers: &HeaderMap) -> anyhow::Result<RequestIdentity> {
        self.authenticate_with_client_cert(headers, None)
    }

    pub fn authenticate_with_client_cert(
        &self,
        headers: &HeaderMap,
        client_cert_fingerprint: Option<&str>,
    ) -> anyhow::Result<RequestIdentity> {
        if let Some(fingerprint) = client_cert_fingerprint {
            let normalized = fingerprint.trim().to_ascii_lowercase();
            if let Some(identity) = self.mtls_identities.get(&normalized) {
                return Ok(RequestIdentity {
                    subject: identity.subject.clone(),
                    tenant: identity.tenant.clone(),
                    scopes: identity.scopes.clone(),
                    schemas: identity.schemas.clone(),
                });
            }
        }
        let Some(header) = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
        else {
            if client_cert_fingerprint.is_some() {
                return Err(AuthError::AccessDenied.into());
            }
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
        if let Some(identity) = self.tokens.get(&digest) {
            return Ok(RequestIdentity {
                subject: identity.subject.clone(),
                tenant: identity.tenant.clone(),
                scopes: identity.scopes.clone(),
                schemas: identity.schemas.clone(),
            });
        }
        if let Some(oidc) = &self.oidc {
            let identity = oidc
                .verify(token)
                .map_err(|_| anyhow::anyhow!(AuthError::AccessDenied))?;
            return Ok(RequestIdentity {
                subject: identity.subject,
                tenant: identity.tenant,
                scopes: identity.scopes,
                schemas: identity.schemas,
            });
        }
        Err(anyhow::anyhow!(AuthError::AccessDenied))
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

    /// Authorize an explicitly supplied identity against a required scope.
    ///
    /// Unlike [`Self::authorize`], which reads a task-local, this helper is
    /// used with identities captured at transport/session creation, so it
    /// stays effective when tool execution runs on a spawned task that does
    /// not inherit task-local values. When `required` is set (HTTP
    /// transports), a missing identity fails closed instead of open.
    pub fn authorize_identity(
        identity: &Option<RequestIdentity>,
        scope: &str,
        required: bool,
    ) -> anyhow::Result<()> {
        match identity {
            Some(identity) => {
                if identity
                    .scopes
                    .iter()
                    .any(|candidate| candidate == scope || candidate == "*")
                {
                    Ok(())
                } else {
                    anyhow::bail!(AuthError::AccessDenied);
                }
            }
            None if required => anyhow::bail!(AuthError::Required),
            None => Ok(()),
        }
    }

    pub async fn scope<F, T>(&self, identity: RequestIdentity, operation: F) -> T
    where
        F: std::future::Future<Output = T> + Send,
        T: Send,
    {
        REQUEST_IDENTITY.scope(Some(identity), operation).await
    }
}

#[cfg(test)]
#[path = "tests/auth.rs"]
mod tests;
