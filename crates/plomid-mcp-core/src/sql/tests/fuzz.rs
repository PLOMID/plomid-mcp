//
// © 2026 PLOMID Technologies INDIA
// Licensed under the Apache License, Version 2.0.
//
// Property-based fuzz tests for the SQL lexer, statement splitter, parameter
// substitution path, and conservative read-only policy. Inputs are arbitrary
// strings so malformed quotes, nested comments, dollar tags, and multibyte
// characters are exercised without panicking.

use proptest::prelude::*;

use super::{SqlRequest, substitute_parameters, validate_read_only};

fn sql_request(sql: &str, parameters: Vec<String>) -> SqlRequest {
    SqlRequest {
        sql: sql.to_owned(),
        parameters,
        row_limit: 10,
        timeout_ms: 1_000,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES").ok().and_then(|cases| cases.parse().ok()).unwrap_or(256)
    ))]

    #[test]
    fn arbitrary_sql_never_panics_and_validated_reads_are_safe(
        sql in prop::collection::vec(any::<char>(), 0..256).prop_map(|chars| chars.into_iter().collect::<String>()),
        parameters in prop::collection::vec(prop::collection::vec(any::<char>(), 0..32).prop_map(|chars| chars.into_iter().collect::<String>()), 0..4),
    ) {
        let parsed = validate_read_only(sql_request(&sql, parameters.clone()));
        if let Ok(validated) = parsed {
            prop_assert!(!validated.sql.is_empty());
            prop_assert!(!validated.sql.as_bytes().contains(&0));
            prop_assert!(validate_read_only(sql_request(&validated.sql, validated.parameters)).is_ok());
        }
    }

    #[test]
    fn parameter_substitution_never_panics(
        sql in prop::collection::vec(any::<char>(), 0..256).prop_map(|chars| chars.into_iter().collect::<String>()),
        value in prop::collection::vec(any::<char>(), 0..64).prop_map(|chars| chars.into_iter().collect::<String>()),
    ) {
        if let Ok(substituted) = substitute_parameters(&sql, std::slice::from_ref(&value)) {
            prop_assert!(!substituted.as_bytes().contains(&0));
        }
    }

    #[test]
    fn sql_token_alphabet_never_panics(
        tokens in prop::collection::vec(
            prop_oneof![
                Just("SELECT"), Just(" "), Just("'"), Just("''"), Just("E'"), Just("\""),
                Just("--"), Just("\n"), Just("/*"), Just("*/"), Just("$tag$"), Just("$1"),
                Just(";"), Just("\\"), Just("("), Just(")"), Just("a"), Just("é"), Just("::"),
                Just("INSERT INTO"), Just("EXPLAIN"), Just("WITH"), Just("INTO"), Just(";"),
            ],
            0..128,
        )) {
        let sql = tokens.concat();
        let _ = validate_read_only(sql_request(&sql, vec!["value".into()]));
        let _ = substitute_parameters(&sql, &["value".into()]);
    }
}
