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
// Conservative SQL classification, limits, parameter checks, read-only
// enforcement, and controlled-write validation.
use super::lexer::{lexical_words, split_statements};
use super::{
    ExplainRequest, MAX_PARAMETER_BYTES, MAX_PARAMETERS, MAX_ROW_LIMIT, MAX_SQL_BYTES,
    MAX_TIMEOUT_MS, SqlRequest, StatementClass, ValidatedSql, ValidatedWrite, WriteRequest,
};
use anyhow::{Result, bail};
use sqlparser::{
    ast::{Expr, ObjectName, ObjectNamePart, Query, Select, Statement, Visit, Visitor},
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use std::ops::ControlFlow;
use std::time::Duration;

/// Enforce the request's schema scope for statically named relations and
/// qualified function calls. Empty allowlists leave the database role's
/// normal search path and privileges authoritative. The database role remains
/// the security boundary for indirect access through unqualified functions,
/// views, and backend-specific features.
pub fn validate_schema_scope(sql: &str, allowed_schemas: &[String]) -> Result<()> {
    if allowed_schemas.is_empty() {
        return Ok(());
    }

    let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql)
        .map_err(|_| anyhow::anyhow!("schema-scoped SQL could not be safely analyzed"))?;
    if statements.len() != 1 {
        bail!("schema-scoped SQL must contain exactly one statement");
    }

    let mut checker = SchemaScopeChecker {
        allowed_schemas,
        violation: None,
    };
    let _ = statements.visit(&mut checker);
    if let Some(reason) = checker.violation {
        bail!("{reason}");
    }
    Ok(())
}

struct SchemaScopeChecker<'a> {
    allowed_schemas: &'a [String],
    violation: Option<String>,
}

impl SchemaScopeChecker<'_> {
    fn check_object_name(&mut self, name: &ObjectName, kind: &str) -> ControlFlow<()> {
        if name
            .0
            .iter()
            .any(|part| matches!(part, ObjectNamePart::Function(_)))
        {
            self.violation = Some(format!(
                "dynamic {kind} names are not allowed in scoped SQL"
            ));
            return ControlFlow::Break(());
        }
        if name.0.len() == 1 {
            return ControlFlow::Continue(());
        }
        if name.0.len() != 2 {
            self.violation = Some(format!(
                "database-qualified {kind} names are outside schema policy"
            ));
            return ControlFlow::Break(());
        }
        let Some(schema) = name.0[0].as_ident() else {
            self.violation = Some(format!(
                "dynamic schema names are not allowed in scoped SQL for {kind} names"
            ));
            return ControlFlow::Break(());
        };
        let schema_name = if schema.quote_style.is_none() {
            schema.value.to_ascii_lowercase()
        } else {
            schema.value.clone()
        };
        if !self
            .allowed_schemas
            .iter()
            .any(|allowed| allowed == &schema_name)
        {
            self.violation = Some(format!(
                "SQL {kind} is outside the authenticated schema policy"
            ));
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

impl Visitor for SchemaScopeChecker<'_> {
    type Break = ();

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        self.check_object_name(relation, "relation")
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(function) = expression {
            return self.check_object_name(&function.name, "function");
        }
        ControlFlow::Continue(())
    }
}

pub fn validate_read_only(request: SqlRequest) -> Result<ValidatedSql> {
    if request.sql.len() > MAX_SQL_BYTES {
        bail!("SQL exceeds the {} byte limit", MAX_SQL_BYTES);
    }
    if request.sql.as_bytes().contains(&0) {
        bail!("SQL must not contain NUL bytes");
    }
    if request.sql.trim().is_empty() {
        bail!("SQL must not be empty");
    }
    if request.parameters.len() > MAX_PARAMETERS {
        bail!("too many parameters; maximum is {}", MAX_PARAMETERS);
    }
    if request
        .parameters
        .iter()
        .any(|value| value.len() > MAX_PARAMETER_BYTES)
    {
        bail!("a parameter exceeds the {} byte limit", MAX_PARAMETER_BYTES);
    }
    if request
        .parameters
        .iter()
        .any(|value| value.as_bytes().contains(&0))
    {
        bail!("SQL parameter values must not contain NUL bytes");
    }
    let statements = split_statements(&request.sql)?;
    if statements.len() != 1 {
        bail!("exactly one SQL statement is required");
    }
    let statement = statements[0];
    let words = lexical_words(statement)?;
    let first_word = words.first().map(String::as_str).unwrap_or_default();
    let statement_class = classify_statement(first_word);
    match statement_class {
        StatementClass::Read | StatementClass::Explain | StatementClass::SessionRead => {}
        _ => bail!(
            "statement is not permitted in read-only mode: {:?}",
            statement_class
        ),
    }
    if matches!(
        statement_class,
        StatementClass::Read | StatementClass::Explain
    ) && contains_data_modifying_sql(statement, first_word)?
    {
        bail!("data-modifying SQL is not permitted in read-only mode");
    }
    Ok(ValidatedSql {
        sql: statement.trim().to_string(),
        parameters: request.parameters,
        row_limit: request.row_limit.clamp(1, MAX_ROW_LIMIT),
        timeout: Duration::from_millis(request.timeout_ms.clamp(1, MAX_TIMEOUT_MS)),
        statement_class,
    })
}

fn contains_data_modifying_sql(sql: &str, first_word: &str) -> Result<bool> {
    let parsed = match Parser::parse_sql(&PostgreSqlDialect {}, sql) {
        Ok(statements) => statements,
        Err(_) if matches!(first_word, "WITH" | "EXPLAIN") => {
            bail!("read-only SQL could not be safely analyzed")
        }
        Err(_) => {
            // PLOMID-specific SELECT expressions (for example vector distance
            // operators) may not parse under the generic PostgreSQL dialect.
            // Keep those reads available while still rejecting SELECT INTO.
            let words = lexical_words(sql)?;
            return Ok(words.iter().any(|word| word == "INTO"));
        }
    };
    let mut checker = ReadSafetyChecker { found: false };
    let _ = parsed.visit(&mut checker);
    Ok(checker.found)
}

struct ReadSafetyChecker {
    found: bool,
}

impl Visitor for ReadSafetyChecker {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<Self::Break> {
        if matches!(
            statement,
            Statement::Query(_) | Statement::Explain { .. } | Statement::ExplainTable { .. }
        ) {
            return ControlFlow::Continue(());
        }
        self.found = true;
        ControlFlow::Break(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        if select.into.is_some() {
            self.found = true;
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if !query.locks.is_empty() {
            self.found = true;
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

pub fn validate_explain(request: ExplainRequest) -> Result<ValidatedSql> {
    let validated = validate_read_only(SqlRequest {
        sql: request.sql,
        parameters: request.parameters,
        row_limit: request.row_limit,
        timeout_ms: request.timeout_ms,
    })?;
    if validated.statement_class != StatementClass::Explain {
        bail!("plomid.sql.explain requires an EXPLAIN statement");
    }
    Ok(validated)
}

pub fn validate_write(request: WriteRequest) -> Result<ValidatedWrite> {
    if request.sql.len() > MAX_SQL_BYTES {
        bail!("SQL exceeds the {} byte limit", MAX_SQL_BYTES);
    }
    if request.sql.as_bytes().contains(&0) {
        bail!("SQL must not contain NUL bytes");
    }
    if request.parameters.len() > MAX_PARAMETERS {
        bail!("too many parameters; maximum is {}", MAX_PARAMETERS);
    }
    if request
        .parameters
        .iter()
        .any(|value| value.len() > MAX_PARAMETER_BYTES)
    {
        bail!("a parameter exceeds the {} byte limit", MAX_PARAMETER_BYTES);
    }
    if request
        .parameters
        .iter()
        .any(|value| value.as_bytes().contains(&0))
    {
        bail!("SQL parameter values must not contain NUL bytes");
    }
    if request.approval_token.trim().is_empty() {
        bail!("approval_token is required");
    }
    let idempotency_key_length = request.idempotency_key.len();
    if !(16..=256).contains(&idempotency_key_length) {
        bail!("idempotency_key must contain 16 to 256 characters");
    }
    let statements = split_statements(&request.sql)?;
    if statements.len() != 1 {
        bail!("exactly one SQL statement is required");
    }
    let statement = statements[0];
    let words = lexical_words(statement)?;
    let first_word = words.first().map(String::as_str).unwrap_or_default();
    if !matches!(classify_statement(first_word), StatementClass::Mutation) {
        bail!("only DML statements are permitted by controlled-write mode");
    }
    Ok(ValidatedWrite {
        sql: statement.trim().to_string(),
        parameters: request.parameters,
        timeout: Duration::from_millis(request.timeout_ms.clamp(1, MAX_TIMEOUT_MS)),
        idempotency_key: request.idempotency_key,
        approval_token: request.approval_token,
    })
}

fn classify_statement(first_word: &str) -> StatementClass {
    match first_word {
        "SELECT" | "WITH" | "VALUES" => StatementClass::Read,
        "EXPLAIN" => StatementClass::Explain,
        "SHOW" | "DESCRIBE" | "USE" | "SET" => StatementClass::SessionRead,
        "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" => {
            StatementClass::Transaction
        }
        "INSERT" | "UPDATE" | "DELETE" | "MERGE" => StatementClass::Mutation,
        "CREATE" | "ALTER" | "DROP" | "COMMENT" | "GRANT" | "REVOKE" | "TRUNCATE" | "COPY" => {
            StatementClass::Administrative
        }
        _ => StatementClass::Unknown,
    }
}
