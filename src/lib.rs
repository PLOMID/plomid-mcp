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
//! Public compatibility facade for the `plomid-mcp-core` implementation crate.

pub use plomid_mcp_core::{cli, config, database, errors, mcp, sql, startup, transport};

#[cfg(test)]
#[path = "tests/cli.rs"]
mod tests;
