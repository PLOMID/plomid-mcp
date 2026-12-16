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
// SQL lexical scanner shared by policy analysis and the compatibility
// parameter path. It understands PostgreSQL comments, dollar quotes,
// quoted identifiers, and escape-string literals so statement boundaries
// and keyword classification cannot drift from the server's parser.

use anyhow::{Context, Result, bail};

#[derive(Debug)]
enum QuoteState {
    Single { backslash_escapes: bool },
    Double,
    Dollar(String),
}

fn is_identifier_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_' || character == '$'
}

fn is_escape_string_quote(value: &str, quote_index: usize) -> bool {
    let prefix = &value[..quote_index];
    let Some(last) = prefix.chars().next_back() else {
        return false;
    };
    if last != 'e' && last != 'E' {
        return false;
    }
    let before_e = &prefix[..prefix.len() - last.len_utf8()];
    !before_e.chars().next_back().is_some_and(is_identifier_char)
}

/// Return the byte index of the closing `$` when a valid PostgreSQL
/// dollar-quote delimiter opens at `index`.
fn dollar_tag_end(value: &str, index: usize) -> Option<usize> {
    if value.as_bytes().get(index) != Some(&b'$') {
        return None;
    }
    let rest = &value[index + 1..];
    let relative_end = rest.find('$')?;
    let tag = &rest[..relative_end];
    if !tag.is_empty() {
        let mut characters = tag.chars();
        let first = characters.next()?;
        if !(first.is_ascii_alphabetic() || first == '_') {
            return None;
        }
        if !characters.all(|character| character.is_ascii_alphanumeric() || character == '_') {
            return None;
        }
    }
    Some(index + 1 + relative_end)
}

/// Split a SQL string into top-level statements while preserving comments
/// and literals. Semicolons inside quotes, dollar quotes, or comments do not
/// split a statement.
pub(crate) fn split_statements(value: &str) -> Result<Vec<&str>> {
    let mut statements = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<QuoteState> = None;
    let mut line_comment = false;
    let mut block_comment = 0_u32;
    let bytes = value.as_bytes();
    let mut index = 0usize;

    while index < bytes.len() {
        let character = value[index..]
            .chars()
            .next()
            .ok_or_else(|| anyhow::anyhow!("invalid SQL boundary"))?;
        let size = character.len_utf8();

        if line_comment {
            if character == '\n' {
                line_comment = false;
            }
            index += size;
            continue;
        }
        if block_comment > 0 {
            if value[index..].starts_with("/*") {
                block_comment += 1;
                index += 2;
                continue;
            }
            if value[index..].starts_with("*/") {
                block_comment -= 1;
                index += 2;
                continue;
            }
            index += size;
            continue;
        }
        if let Some(state) = quote.as_mut() {
            match state {
                QuoteState::Single { backslash_escapes } => {
                    if *backslash_escapes && character == '\\' {
                        index += size;
                        if index < bytes.len() {
                            let next = value[index..]
                                .chars()
                                .next()
                                .ok_or_else(|| anyhow::anyhow!("invalid SQL escape boundary"))?;
                            index += next.len_utf8();
                        }
                        continue;
                    }
                    if character == '\'' {
                        if index + 1 < bytes.len() && bytes[index + 1] == b'\'' {
                            index += 2;
                            continue;
                        }
                        quote = None;
                    }
                    index += size;
                    continue;
                }
                QuoteState::Double => {
                    if character == '"' {
                        if index + 1 < bytes.len() && bytes[index + 1] == b'"' {
                            index += 2;
                            continue;
                        }
                        quote = None;
                    }
                    index += size;
                    continue;
                }
                QuoteState::Dollar(delimiter) => {
                    if value[index..].starts_with(delimiter.as_str()) {
                        index += delimiter.len();
                        quote = None;
                    } else {
                        index += size;
                    }
                    continue;
                }
            }
        }

        if value[index..].starts_with("--") {
            line_comment = true;
            index += 2;
            continue;
        }
        if value[index..].starts_with("/*") {
            block_comment = 1;
            index += 2;
            continue;
        }
        if character == '\'' {
            quote = Some(QuoteState::Single {
                backslash_escapes: is_escape_string_quote(value, index),
            });
            index += size;
            continue;
        }
        if character == '"' {
            quote = Some(QuoteState::Double);
            index += size;
            continue;
        }
        if character == '$'
            && let Some(end) = dollar_tag_end(value, index)
        {
            let delimiter = value[index..=end].to_owned();
            quote = Some(QuoteState::Dollar(delimiter.clone()));
            index = end + 1;
            continue;
        }
        if character == ';' {
            statements.push(&value[start..index]);
            start = index + 1;
        }
        index += size;
    }

    if quote.is_some() || block_comment > 0 {
        bail!("unterminated SQL quote or comment");
    }
    if !value[start..].trim().is_empty() {
        statements.push(&value[start..]);
    }
    let statements = statements
        .into_iter()
        .filter(|statement| !statement.trim().is_empty())
        .collect::<Vec<_>>();
    if statements.is_empty() {
        bail!("SQL must contain a statement");
    }
    Ok(statements)
}

/// Extract significant SQL words while ignoring comments, string literals,
/// quoted identifiers, and dollar-quoted bodies. Used for conservative
/// statement classification.
pub(crate) fn lexical_words(value: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut quote: Option<QuoteState> = None;
    let mut line_comment = false;
    let mut block_comment = 0_u32;
    let bytes = value.as_bytes();
    let mut index = 0usize;

    while index < bytes.len() {
        let character = value[index..]
            .chars()
            .next()
            .ok_or_else(|| anyhow::anyhow!("invalid SQL boundary"))?;
        let size = character.len_utf8();

        if line_comment {
            if character == '\n' {
                line_comment = false;
            }
            index += size;
            continue;
        }
        if block_comment > 0 {
            if value[index..].starts_with("/*") {
                block_comment += 1;
                index += 2;
                continue;
            }
            if value[index..].starts_with("*/") {
                block_comment -= 1;
                index += 2;
                continue;
            }
            index += size;
            continue;
        }
        if let Some(state) = quote.as_mut() {
            match state {
                QuoteState::Single { backslash_escapes } => {
                    if *backslash_escapes && character == '\\' {
                        index += size;
                        if index < bytes.len() {
                            let next = value[index..]
                                .chars()
                                .next()
                                .ok_or_else(|| anyhow::anyhow!("invalid SQL escape boundary"))?;
                            index += next.len_utf8();
                        }
                        continue;
                    }
                    if character == '\'' {
                        if index + 1 < bytes.len() && bytes[index + 1] == b'\'' {
                            index += 2;
                            continue;
                        }
                        quote = None;
                    }
                    index += size;
                    continue;
                }
                QuoteState::Double => {
                    if character == '"' {
                        if index + 1 < bytes.len() && bytes[index + 1] == b'"' {
                            index += 2;
                            continue;
                        }
                        quote = None;
                    }
                    index += size;
                    continue;
                }
                QuoteState::Dollar(delimiter) => {
                    if value[index..].starts_with(delimiter.as_str()) {
                        index += delimiter.len();
                        quote = None;
                    } else {
                        index += size;
                    }
                    continue;
                }
            }
        }

        if value[index..].starts_with("--") {
            line_comment = true;
            index += 2;
            continue;
        }
        if value[index..].starts_with("/*") {
            block_comment = 1;
            index += 2;
            continue;
        }
        if character == '\'' {
            quote = Some(QuoteState::Single {
                backslash_escapes: is_escape_string_quote(value, index),
            });
            index += size;
            continue;
        }
        if character == '"' {
            quote = Some(QuoteState::Double);
            index += size;
            continue;
        }
        if character == '$'
            && let Some(end) = dollar_tag_end(value, index)
        {
            let delimiter = value[index..=end].to_owned();
            quote = Some(QuoteState::Dollar(delimiter.clone()));
            index = end + 1;
            continue;
        }
        if character.is_ascii_alphanumeric() || character == '_' {
            let mut end = index + size;
            while end < bytes.len() {
                let next = value[end..]
                    .chars()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("invalid SQL token boundary"))?;
                if next.is_ascii_alphanumeric() || next == '_' {
                    end += next.len_utf8();
                } else {
                    break;
                }
            }
            words.push(value[index..end].to_ascii_uppercase());
            index = end;
            continue;
        }
        index += size;
    }
    if quote.is_some() || block_comment > 0 {
        bail!("unterminated SQL quote or comment");
    }
    Ok(words)
}

/// Substitute positional `$n` placeholders into a validated SQL statement.
///
/// This compatibility path exists for PLOMID endpoints that do not support
/// extended-protocol placeholders. Placeholders inside strings, quoted
/// identifiers, dollar-quoted bodies, and comments are ignored. Values are
/// rendered as standard-conforming single-quoted SQL literals; NUL bytes,
/// `$0`, missing values, and unused values are rejected.
pub fn substitute_parameters(sql: &str, parameters: &[String]) -> Result<String> {
    if sql.as_bytes().contains(&0) {
        bail!("SQL must not contain NUL bytes");
    }
    if parameters.iter().any(|value| value.as_bytes().contains(&0)) {
        bail!("SQL parameter values must not contain NUL bytes");
    }
    let mut output = String::with_capacity(sql.len());
    let mut index = 0usize;
    let bytes = sql.as_bytes();
    let mut quote: Option<QuoteState> = None;
    let mut line_comment = false;
    let mut block_comment = 0_u32;
    let mut used = vec![false; parameters.len()];

    while index < bytes.len() {
        let character = sql[index..]
            .chars()
            .next()
            .ok_or_else(|| anyhow::anyhow!("invalid SQL parameter boundary"))?;
        let size = character.len_utf8();

        if line_comment {
            output.push(character);
            index += size;
            if character == '\n' {
                line_comment = false;
            }
            continue;
        }
        if block_comment > 0 {
            if sql[index..].starts_with("/*") {
                output.push_str("/*");
                index += 2;
                block_comment += 1;
                continue;
            }
            if sql[index..].starts_with("*/") {
                output.push_str("*/");
                index += 2;
                block_comment -= 1;
                continue;
            }
            output.push(character);
            index += size;
            continue;
        }
        if let Some(state) = quote.as_mut() {
            match state {
                QuoteState::Single { backslash_escapes } => {
                    if *backslash_escapes && character == '\\' {
                        output.push(character);
                        index += size;
                        if index < bytes.len() {
                            let next = sql[index..]
                                .chars()
                                .next()
                                .ok_or_else(|| anyhow::anyhow!("invalid SQL escape boundary"))?;
                            output.push(next);
                            index += next.len_utf8();
                        }
                        continue;
                    }
                    output.push(character);
                    index += size;
                    if character == '\'' {
                        if index < bytes.len() && bytes[index] == b'\'' {
                            output.push('\'');
                            index += 1;
                            continue;
                        }
                        quote = None;
                    }
                    continue;
                }
                QuoteState::Double => {
                    output.push(character);
                    index += size;
                    if character == '"' {
                        if index < bytes.len() && bytes[index] == b'"' {
                            output.push('"');
                            index += 1;
                            continue;
                        }
                        quote = None;
                    }
                    continue;
                }
                QuoteState::Dollar(delimiter) => {
                    if sql[index..].starts_with(delimiter.as_str()) {
                        output.push_str(delimiter);
                        index += delimiter.len();
                        quote = None;
                    } else {
                        output.push(character);
                        index += size;
                    }
                    continue;
                }
            }
        }

        if sql[index..].starts_with("--") {
            output.push_str("--");
            index += 2;
            line_comment = true;
            continue;
        }
        if sql[index..].starts_with("/*") {
            output.push_str("/*");
            index += 2;
            block_comment = 1;
            continue;
        }
        if character == '\'' {
            output.push(character);
            quote = Some(QuoteState::Single {
                backslash_escapes: is_escape_string_quote(sql, index),
            });
            index += size;
            continue;
        }
        if character == '"' {
            output.push(character);
            quote = Some(QuoteState::Double);
            index += size;
            continue;
        }
        if character == '$'
            && let Some(end) = dollar_tag_end(sql, index)
        {
            let delimiter = &sql[index..=end];
            output.push_str(delimiter);
            index = end + 1;
            quote = Some(QuoteState::Dollar(delimiter.to_owned()));
            continue;
        }
        if character == '$' && index + 1 < bytes.len() && bytes[index + 1].is_ascii_digit() {
            let mut end = index + 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let number: usize = sql[index + 1..end]
                .parse()
                .context("invalid SQL parameter number")?;
            if number == 0 {
                bail!("SQL parameter $0 is not valid");
            }
            if number > parameters.len() {
                bail!("SQL parameter ${number} has no supplied value");
            }
            let value = &parameters[number - 1];
            used[number - 1] = true;
            output.push('\'');
            for value_character in value.chars() {
                if value_character == '\'' {
                    output.push_str("''");
                } else {
                    output.push(value_character);
                }
            }
            output.push('\'');
            index = end;
            continue;
        }
        output.push(character);
        index += size;
    }
    if quote.is_some() || block_comment > 0 {
        bail!("unterminated SQL quote or comment");
    }
    if used.iter().any(|was_used| !was_used) {
        bail!("SQL parameter list contains an unused value");
    }
    Ok(output)
}
