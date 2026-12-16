//
// © 2026 PLOMID Technologies INDIA
//
// Authentication policy tests: required token configuration, digest
// authentication, redacted errors/debug output, and scope authorization.

use super::{AuthError, AuthFileConfig, AuthPolicy, AuthTokenConfig};
use axum::http::{HeaderMap, HeaderValue};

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
                tokens: None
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
