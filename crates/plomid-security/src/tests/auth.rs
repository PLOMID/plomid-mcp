//
// © 2026 PLOMID Technologies INDIA
//
// Authentication policy tests: required token configuration, digest
// authentication, redacted errors/debug output, and scope authorization.

use super::{
    AuthError, AuthFileConfig, AuthMtlsClientConfig, AuthPolicy, AuthTokenConfig, OidcFileConfig,
    RequestIdentity,
};
use axum::http::{HeaderMap, HeaderValue};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::json;
use tempfile::NamedTempFile;

const SECRET_DIGEST: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";

fn policy() -> AuthPolicy {
    AuthPolicy::from_file(
        AuthFileConfig {
            required: Some(true),
            tokens: Some(vec![AuthTokenConfig {
                token_sha256: SECRET_DIGEST.into(),
                subject: "agent".into(),
                tenant: Some("tenant-a".into()),
                scopes: vec!["sql:read".into()],
                schemas: vec!["public".into()],
            }]),
            oidc: None,
            mtls_clients: None,
        },
        false,
    )
    .expect("policy")
}

#[test]
fn rejects_required_policy_without_tokens() {
    assert!(
        AuthPolicy::from_file(
            AuthFileConfig {
                required: Some(true),
                tokens: None,
                oidc: None,
                mtls_clients: None,
            },
            false
        )
        .is_err()
    );
}

#[test]
fn rejects_invalid_auth_token_fields() {
    for token in [
        AuthTokenConfig {
            token_sha256: "short".into(),
            subject: "agent".into(),
            tenant: None,
            scopes: Vec::new(),
            schemas: Vec::new(),
        },
        AuthTokenConfig {
            token_sha256: SECRET_DIGEST.into(),
            subject: " ".into(),
            tenant: None,
            scopes: Vec::new(),
            schemas: Vec::new(),
        },
        AuthTokenConfig {
            token_sha256: SECRET_DIGEST.into(),
            subject: "agent".into(),
            tenant: None,
            scopes: vec![String::new()],
            schemas: Vec::new(),
        },
        AuthTokenConfig {
            token_sha256: SECRET_DIGEST.into(),
            subject: "agent".into(),
            tenant: None,
            scopes: Vec::new(),
            schemas: vec![" ".into()],
        },
    ] {
        assert!(
            AuthPolicy::from_file(
                AuthFileConfig {
                    required: Some(true),
                    tokens: Some(vec![token]),
                    oidc: None,
                    mtls_clients: None,
                },
                false
            )
            .is_err()
        );
    }
}

#[test]
fn authenticates_bearer_identity_from_digest() {
    let policy = policy();
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("Bearer secret"));
    let identity = policy.authenticate(&headers).expect("identity");
    assert_eq!(identity.subject, "agent");
    assert_eq!(identity.tenant.as_deref(), Some("tenant-a"));
    assert_eq!(identity.schemas, vec!["public"]);

    let mut mixed_case = HeaderMap::new();
    mixed_case.insert("authorization", HeaderValue::from_static("bearer secret"));
    assert_eq!(
        policy.authenticate(&mixed_case).expect("identity").subject,
        "agent"
    );
}

#[test]
fn rejects_missing_malformed_and_unknown_bearer_tokens_without_echoing_them() {
    let policy = policy();

    let missing = policy
        .authenticate(&HeaderMap::new())
        .expect_err("missing token");
    assert_eq!(
        missing.downcast_ref::<AuthError>(),
        Some(&AuthError::Required)
    );
    assert_eq!(missing.to_string(), "AUTH_REQUIRED");

    let mut malformed = HeaderMap::new();
    malformed.insert("authorization", HeaderValue::from_static("Basic secret"));
    assert!(
        policy
            .authenticate(&malformed)
            .expect_err("basic scheme")
            .to_string()
            .contains("AUTH_REQUIRED")
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer not-secret"),
    );
    let unknown = policy.authenticate(&headers).expect_err("unknown token");
    assert_eq!(unknown.to_string(), "ACCESS_DENIED");
    assert!(!unknown.to_string().contains("not-secret"));
}

#[test]
fn compares_token_digests_with_normalized_hex() {
    assert!(AuthPolicy::verify_token_digest("secret", SECRET_DIGEST));
    assert!(AuthPolicy::verify_token_digest(
        "secret",
        &SECRET_DIGEST.to_ascii_uppercase()
    ));
    assert!(!AuthPolicy::verify_token_digest(
        "not-secret",
        SECRET_DIGEST
    ));
}

#[test]
fn debug_output_redacts_configured_credential_entries() {
    let output = format!("{:?}", policy());
    assert!(output.contains("redacted credential entries"));
    assert!(!output.contains(SECRET_DIGEST));
    assert!(!output.contains("agent"));
}

fn oidc_policy(jwks_path: std::path::PathBuf) -> AuthPolicy {
    AuthPolicy::from_file(
        AuthFileConfig {
            required: Some(true),
            tokens: None,
            oidc: Some(OidcFileConfig {
                issuer: "https://issuer.example".into(),
                audience: Some("plomid-mcp".into()),
                jwks_url: None,
                jwks_path: Some(jwks_path),
                algorithms: vec!["HS256".into()],
                required_scopes: vec!["mcp:read".into()],
                scope_claim: "scope".into(),
                schemas_claim: "schemas".into(),
                tenant_claim: "tenant".into(),
                jwks_refresh_secs: 300,
            }),
            mtls_clients: None,
        },
        false,
    )
    .expect("oidc policy")
}

#[test]
fn authenticates_oidc_jwt_with_scopes_schemas_and_tenant() {
    let jwks = NamedTempFile::new().expect("jwks");
    std::fs::write(
        jwks.path(),
        r#"{"keys":[{"kty":"oct","kid":"test-key","alg":"HS256","k":"c2VjcmV0"}]}"#,
    )
    .expect("write jwks");
    let claims = json!({
        "sub": "oidc-agent",
        "iss": "https://issuer.example",
        "aud": "plomid-mcp",
        "exp": chrono_future_expiry(),
        "scope": "mcp:read sql:read",
        "schemas": ["public", "tenant_a"],
        "tenant": "tenant-a"
    });
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test-key".into());
    let token = encode(&header, &claims, &EncodingKey::from_secret(b"secret")).expect("encode");
    let policy = oidc_policy(jwks.path().to_path_buf());
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let identity = policy.authenticate(&headers).expect("oidc identity");
    assert_eq!(identity.subject, "oidc-agent");
    assert_eq!(identity.tenant.as_deref(), Some("tenant-a"));
    assert_eq!(identity.scopes, vec!["mcp:read", "sql:read"]);
    assert_eq!(identity.schemas, vec!["public", "tenant_a"]);
}

#[test]
fn rejects_oidc_token_with_wrong_issuer_audience_or_scope() {
    let jwks = NamedTempFile::new().expect("jwks");
    std::fs::write(
        jwks.path(),
        r#"{"keys":[{"kty":"oct","kid":"test-key","alg":"HS256","k":"c2VjcmV0"}]}"#,
    )
    .expect("write jwks");
    let policy = oidc_policy(jwks.path().to_path_buf());
    for claims in [
        json!({"sub":"agent","iss":"https://wrong.example","aud":"plomid-mcp","exp":chrono_future_expiry(),"scope":"mcp:read"}),
        json!({"sub":"agent","iss":"https://issuer.example","aud":"wrong","exp":chrono_future_expiry(),"scope":"mcp:read"}),
        json!({"sub":"agent","iss":"https://issuer.example","aud":"plomid-mcp","exp":chrono_future_expiry(),"scope":"sql:read"}),
    ] {
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .expect("encode");
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let error = policy
            .authenticate(&headers)
            .expect_err("reject oidc token");
        assert_eq!(error.to_string(), "ACCESS_DENIED");
    }
}

fn chrono_future_expiry() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 3600
}

#[test]
fn authenticates_mtls_certificate_fingerprint_identity() {
    let fingerprint = "ab".repeat(32);
    let policy = AuthPolicy::from_file(
        AuthFileConfig {
            required: Some(true),
            tokens: None,
            oidc: None,
            mtls_clients: Some(vec![AuthMtlsClientConfig {
                cert_sha256: fingerprint.clone(),
                subject: "mtls-agent".into(),
                tenant: Some("tenant-mtls".into()),
                scopes: vec!["mcp:read".into(), "sql:read".into()],
                schemas: vec!["public".into()],
            }]),
        },
        false,
    )
    .expect("mtls policy");
    let identity = policy
        .authenticate_with_client_cert(&HeaderMap::new(), Some(&fingerprint))
        .expect("mtls identity");
    assert_eq!(identity.subject, "mtls-agent");
    assert_eq!(identity.tenant.as_deref(), Some("tenant-mtls"));
    let unmapped = policy
        .authenticate_with_client_cert(&HeaderMap::new(), Some(&"cd".repeat(32)))
        .expect_err("unmapped cert");
    assert_eq!(unmapped.to_string(), "ACCESS_DENIED");
}

#[tokio::test]
async fn scope_authorization_enforces_request_scopes_and_wildcard() {
    let policy = policy();
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("Bearer secret"));
    let identity = policy.authenticate(&headers).expect("identity");

    let allowed = policy
        .scope(identity.clone(), async {
            AuthPolicy::authorize("sql:read").is_ok()
        })
        .await;
    assert!(allowed);
    let denied = policy
        .scope(identity, async {
            AuthPolicy::authorize("schema:read").is_err()
        })
        .await;
    assert!(denied);
}

#[test]
fn explicit_identity_authorization_fails_closed_when_required() {
    let limited = Some(RequestIdentity {
        subject: "limited".into(),
        tenant: None,
        scopes: vec!["mcp:read".into()],
        schemas: Vec::new(),
    });
    assert!(AuthPolicy::authorize_identity(&limited, "mcp:read", true).is_ok());
    assert!(AuthPolicy::authorize_identity(&limited, "sql:read", true).is_err());
    assert!(AuthPolicy::authorize_identity(&limited, "sql:write", true).is_err());
    // Missing identity: denied when required (HTTP), allowed only when the
    // transport explicitly has no identity layer (STDIO).
    assert!(AuthPolicy::authorize_identity(&None, "sql:read", true).is_err());
    assert!(AuthPolicy::authorize_identity(&None, "sql:read", false).is_ok());
    let wildcard = RequestIdentity {
        subject: "admin".into(),
        tenant: None,
        scopes: vec!["*".into()],
        schemas: Vec::new(),
    };
    assert!(AuthPolicy::authorize_identity(&Some(wildcard), "sql:write", true).is_ok());
}
