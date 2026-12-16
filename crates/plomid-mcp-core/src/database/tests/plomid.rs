//
// © 2026 PLOMID Technologies INDIA
//
// Database adapter unit tests: compatibility parameter substitution, private
// lexical helpers, result value parsing, and explicit-transaction error
// classification.

use std::time::Duration;

use super::{
    is_explicit_txn_table_function_error, is_timeout_error, parse_simple_value, quote_identifier,
    sql_literal,
};
use crate::sql::substitute_parameters;

#[test]
fn substitutes_only_real_parameters() {
    let sql = "SELECT '$1', $$ $2 $$, $1 /* $2 */ -- $2\n";
    assert_eq!(
        substitute_parameters(sql, &["safe'".into()]).unwrap(),
        "SELECT '$1', $$ $2 $$, 'safe''' /* $2 */ -- $2\n"
    );
}

#[test]
fn rejects_unused_parameters() {
    assert!(substitute_parameters("SELECT 1", &["unused".into()]).is_err());
    assert!(substitute_parameters("SELECT $2", &["one".into(), "two".into()]).is_err());
}

#[test]
fn identifies_plomid_explicit_transaction_table_function_error() {
    assert!(is_explicit_txn_table_function_error(&anyhow::anyhow!(
        "db error: ERROR: table function \"plomid_stat_counters\" inside explicit transactions is not yet supported"
    )));
    assert!(!is_explicit_txn_table_function_error(&anyhow::anyhow!(
        "syntax error at or near SELECT"
    )));
}

#[tokio::test]
async fn classifies_wrapped_timeout_errors() {
    let elapsed = tokio::time::timeout(Duration::from_millis(1), std::future::pending::<()>())
        .await
        .expect_err("timeout should elapse");
    let wrapped = anyhow::Error::new(elapsed).context("PLOMID read timed out");
    assert!(is_timeout_error(&wrapped));
    assert!(!is_timeout_error(&anyhow::anyhow!("syntax error")));
}

#[test]
fn quotes_identifiers_and_literals_safely() {
    assert_eq!(quote_identifier("tenant_a"), "\"tenant_a\"");
    assert_eq!(quote_identifier("odd\"name"), "\"odd\"\"name\"");
    assert_eq!(sql_literal("public"), "'public'");
    assert_eq!(sql_literal("o'reilly"), "'o''reilly'");
}

#[test]
fn parses_simple_values_without_losing_non_finite_numbers() {
    assert_eq!(parse_simple_value(None), serde_json::Value::Null);
    assert_eq!(parse_simple_value(Some("42")), serde_json::json!(42));
    assert_eq!(parse_simple_value(Some("true")), serde_json::json!(true));
    assert_eq!(parse_simple_value(Some("[1,2]")), serde_json::json!([1, 2]));
    assert_eq!(
        parse_simple_value(Some("NaN")),
        serde_json::Value::String("NaN".into())
    );
    assert_eq!(
        parse_simple_value(Some("text")),
        serde_json::Value::String("text".into())
    );
}
