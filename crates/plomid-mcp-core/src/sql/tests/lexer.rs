//
// © 2026 PLOMID Technologies INDIA
//
// SQL compatibility substitution tests: literal/comment awareness, escape
// strings, dollar quotes, positional placeholder validation, and NUL guards.

use super::substitute_parameters;

#[test]
fn substitutes_only_real_parameters() {
    let sql = "SELECT '$1', $$ $2 $$, $1 /* $2 */ -- $2\n";
    assert_eq!(
        substitute_parameters(sql, &["safe'".into()]).unwrap(),
        "SELECT '$1', $$ $2 $$, 'safe''' /* $2 */ -- $2\n"
    );
}

#[test]
fn leaves_escape_string_placeholders_untouched() {
    let sql = "SELECT E'it\\'s $1'";
    assert_eq!(
        substitute_parameters(sql, &[]).unwrap(),
        "SELECT E'it\\'s $1'"
    );
}

#[test]
fn supports_repeated_parameters_and_quoted_identifiers() {
    assert_eq!(
        substitute_parameters("SELECT \"$1\", $1, $2, $1", &["a'b".into(), "two".into()]).unwrap(),
        "SELECT \"$1\", 'a''b', 'two', 'a''b'"
    );
}

#[test]
fn rejects_unused_missing_zero_and_nul_parameters() {
    assert!(substitute_parameters("SELECT 1", &["unused".into()]).is_err());
    assert!(substitute_parameters("SELECT $2", &["one".into(), "two".into()]).is_err());
    assert!(substitute_parameters("SELECT $2", &["one".into()]).is_err());
    assert!(substitute_parameters("SELECT $0", &["one".into()]).is_err());
    assert!(substitute_parameters("SELECT $1", &["bad\0value".into()]).is_err());
    assert!(substitute_parameters("SELECT 'bad\0sql'", &[]).is_err());
    assert!(substitute_parameters("SELECT 'unterminated", &[]).is_err());
}

#[test]
fn rejects_invalid_dollar_quote_tag_starting_with_digit_as_non_quote() {
    assert!(substitute_parameters("SELECT $1$", &[]).is_err());
    assert_eq!(
        substitute_parameters("SELECT $tag$ $1 $tag$", &[]).unwrap(),
        "SELECT $tag$ $1 $tag$"
    );
}
