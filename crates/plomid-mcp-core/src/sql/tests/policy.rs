//
// © 2026 PLOMID Technologies INDIA
//
// SQL policy tests: statement classification, lexer boundaries, schema
// isolation, controlled-write validation, and size/parameter limits.

use super::{
    ExplainRequest, SqlRequest, StatementClass, WriteRequest, validate_explain, validate_read_only,
    validate_schema_scope, validate_write,
};

fn request(sql: &str) -> SqlRequest {
    SqlRequest {
        sql: sql.to_string(),
        parameters: Vec::new(),
        row_limit: 100,
        timeout_ms: 10_000,
    }
}

fn write_request(sql: &str) -> WriteRequest {
    WriteRequest {
        sql: sql.to_string(),
        parameters: Vec::new(),
        timeout_ms: 10_000,
        approval_token: "approval-token".into(),
        idempotency_key: "idempotency-key-0001".into(),
    }
}

#[test]
fn accepts_documented_read_families_and_leading_comments() {
    for sql in [
        "SELECT 1",
        "WITH x AS (SELECT 1) SELECT * FROM x",
        "EXPLAIN SELECT 1",
        "SHOW server_version",
        "DESCRIBE users",
        "SET TIME ZONE 'UTC'",
        "-- leading comment\nSELECT 1",
        "/* block comment */ SELECT 1",
    ] {
        assert!(validate_read_only(request(sql)).is_ok(), "{sql}");
    }
}

#[test]
fn rejects_writes_and_multiple_statements() {
    for sql in [
        "INSERT INTO t VALUES (1)",
        "CREATE TABLE t (id INT)",
        "SELECT 1; SELECT 2",
        "/* SELECT */ DROP TABLE users",
        "-- SELECT\nTRUNCATE accounts",
    ] {
        assert!(validate_read_only(request(sql)).is_err(), "{sql}");
    }
}

#[test]
fn rejects_data_modifying_ctes_explain_mutations_and_select_into() {
    for sql in [
        "WITH changed AS (DELETE FROM accounts RETURNING id) SELECT * FROM changed",
        "WITH changed AS (UPDATE accounts SET name = 'x' RETURNING id) SELECT * FROM changed",
        "EXPLAIN INSERT INTO accounts VALUES (1)",
        "EXPLAIN ANALYZE DELETE FROM accounts WHERE id = 1",
        "SELECT * INTO copied_accounts FROM accounts",
    ] {
        assert!(validate_read_only(request(sql)).is_err(), "{sql}");
    }
}

#[test]
fn rejects_lock_clauses_in_read_only_queries() {
    assert!(validate_read_only(request("SELECT * FROM accounts FOR UPDATE")).is_err());
}

#[test]
fn ignores_semicolons_inside_literals_and_comments() {
    let validated =
        validate_read_only(request("SELECT 'a;b' /* ; */ -- ;\n 1")).expect("one statement");
    assert_eq!(validated.statement_class, StatementClass::Read);
    assert!(validate_read_only(request("SELECT /* nested /* ; */ still comment */ 1")).is_ok());
    assert!(validate_read_only(request("SELECT 'unterminated")).is_err());
}

#[test]
fn handles_escaped_and_dollar_quoted_literals() {
    assert!(validate_read_only(request("SELECT 'a'';b' AS value")).is_ok());
    assert!(validate_read_only(request("SELECT $$ body; still one $$ AS value")).is_ok());
    assert!(validate_read_only(request("SELECT $tag$ body; still one $tag$ AS value")).is_ok());
    assert!(validate_read_only(request("SELECT 1; SELECT 2")).is_err());
}

#[test]
fn rejects_statement_smuggling_through_escape_strings_and_invalid_dollar_tags() {
    // A backslash-escaped quote in E'...' must not make the splitter treat
    // the following semicolon as part of the literal.
    assert!(validate_read_only(request("SELECT E'\\''; DROP TABLE accounts; --'")).is_err());
    // Dollar-quote tags cannot start with a digit; `$1$` is not a quote opener.
    assert!(validate_read_only(request("SELECT $1$ hidden; DROP TABLE accounts $1$")).is_err());
}

#[test]
fn validates_parameter_limits_and_nul_bytes() {
    let mut value = request("SELECT $1");
    value.parameters = vec!["ok".into()];
    assert!(validate_read_only(value).is_ok());

    let mut too_many = request("SELECT 1");
    too_many.parameters = vec!["x".into(); 65];
    assert!(validate_read_only(too_many).is_err());

    let mut oversized = request("SELECT $1");
    oversized.parameters = vec!["x".repeat(64 * 1024 + 1)];
    assert!(validate_read_only(oversized).is_err());

    assert!(validate_read_only(request("SELECT 'a\0b'")).is_err());
    let mut nul_parameter = request("SELECT $1");
    nul_parameter.parameters = vec!["a\0b".into()];
    assert!(validate_read_only(nul_parameter).is_err());
}

#[test]
fn explain_requires_explain_statement() {
    assert!(
        validate_explain(ExplainRequest {
            sql: "EXPLAIN SELECT 1".into(),
            parameters: Vec::new(),
            row_limit: 10,
            timeout_ms: 1_000,
        })
        .is_ok()
    );
    assert!(
        validate_explain(ExplainRequest {
            sql: "SELECT 1".into(),
            parameters: Vec::new(),
            row_limit: 10,
            timeout_ms: 1_000,
        })
        .is_err()
    );
}

#[test]
fn schema_scope_rejects_qualified_relations_and_functions_outside_allowlist() {
    let allowed = vec!["tenant_a".to_string()];
    assert!(validate_schema_scope("SELECT * FROM tenant_a.accounts", &allowed).is_ok());
    assert!(validate_schema_scope("SELECT * FROM tenant_b.accounts", &allowed).is_err());
    assert!(
        validate_schema_scope(
            "SELECT * FROM tenant_a.accounts a JOIN tenant_b.secrets s ON a.id = s.id",
            &allowed
        )
        .is_err()
    );
    assert!(validate_schema_scope("SELECT tenant_a.secret_fn()", &allowed).is_ok());
    assert!(validate_schema_scope("SELECT tenant_b.secret_fn()", &allowed).is_err());
}

#[test]
fn schema_scope_checks_nested_relations_and_quoted_identifiers() {
    let allowed = vec!["Tenant A".to_string()];
    assert!(
        validate_schema_scope(
            "SELECT a.id FROM (SELECT id FROM \"Tenant A\".accounts) a",
            &allowed
        )
        .is_ok()
    );
    assert!(validate_schema_scope("SELECT id FROM \"Tenant B\".accounts", &allowed).is_err());
}

#[test]
fn schema_scope_fails_closed_when_sql_cannot_be_analyzed() {
    let allowed = vec!["tenant_a".to_string()];
    assert!(validate_schema_scope("SELECT * FROM tenant_a.accounts <=> $1", &allowed).is_err());
    assert!(validate_schema_scope("SELECT * FROM accounts a", &allowed).is_ok());
}

#[test]
fn schema_scope_checks_controlled_write_targets() {
    let allowed = vec!["tenant_a".to_string()];
    assert!(validate_schema_scope("INSERT INTO tenant_a.events VALUES (1)", &allowed).is_ok());
    assert!(validate_schema_scope("UPDATE tenant_a.events SET id = 2", &allowed).is_ok());
    assert!(validate_schema_scope("DELETE FROM tenant_b.events", &allowed).is_err());
}

#[test]
fn controlled_write_accepts_only_single_dml_statements() {
    for sql in [
        "INSERT INTO tenant_a.events VALUES (1)",
        "UPDATE tenant_a.events SET id = 2 WHERE id = 1",
        "DELETE FROM tenant_a.events WHERE id = 1",
        "MERGE INTO tenant_a.events USING tenant_a.source ON id = id WHEN MATCHED THEN DELETE",
        "-- comment\nUPDATE tenant_a.events SET id = 2",
    ] {
        assert!(validate_write(write_request(sql)).is_ok(), "{sql}");
    }
    for sql in [
        "SELECT * FROM tenant_a.events",
        "TRUNCATE tenant_a.events",
        "COPY tenant_a.events TO '/tmp/out.csv'",
        "CREATE TABLE tenant_a.events (id INT)",
        "INSERT INTO tenant_a.events VALUES (1); DELETE FROM tenant_a.events",
        "WITH changed AS (DELETE FROM tenant_a.events RETURNING id) SELECT * FROM changed",
    ] {
        assert!(validate_write(write_request(sql)).is_err(), "{sql}");
    }
}

#[test]
fn controlled_write_enforces_approval_token_idempotency_and_nul_guards() {
    let mut request = write_request("DELETE FROM tenant_a.events WHERE id = 1");
    request.approval_token.clear();
    assert!(validate_write(request).is_err());

    let mut request = write_request("DELETE FROM tenant_a.events WHERE id = 1");
    request.idempotency_key = "short".into();
    assert!(validate_write(request).is_err());

    let mut request = write_request("DELETE FROM tenant_a.events WHERE id = 1");
    request.parameters = vec!["bad\0value".into()];
    assert!(validate_write(request).is_err());

    let mut request = write_request("DELETE FROM tenant_a.events WHERE id = 1");
    request.sql = "DELETE FROM tenant_a.events WHERE id = 1\0".into();
    assert!(validate_write(request).is_err());
}
