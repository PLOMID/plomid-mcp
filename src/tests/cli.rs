//
// © 2026 PLOMID Technologies INDIA
//
// Root launcher tests: subcommand dispatch, shared settings parsing, and the
// public facade re-exports used by the binary.

use clap::{CommandFactory, Parser};

use crate::cli::{Cli, Command};

#[test]
fn parses_every_documented_subcommand() {
    for name in ["stdio", "http", "validate", "capabilities", "doctor"] {
        let cli = Cli::try_parse_from(["plomid-mcp", name]).expect("valid subcommand");
        assert!(matches!(
            (name, cli.command),
            ("stdio", Command::Stdio)
                | ("http", Command::Http)
                | ("validate", Command::Validate)
                | ("capabilities", Command::Capabilities)
                | ("doctor", Command::Doctor)
        ));
    }
}

#[test]
fn parses_shared_settings_and_rejects_unknown_subcommands() {
    let cli = Cli::try_parse_from([
        "plomid-mcp",
        "http",
        "--bind",
        "127.0.0.1:9090",
        "--database-url",
        "postgresql://user:secret@127.0.0.1:5432/db",
        "--allowed-hosts",
        "localhost,127.0.0.1",
        "--write-enabled",
        "false",
    ])
    .expect("valid settings");
    assert!(matches!(cli.command, Command::Http));
    assert_eq!(cli.settings.bind.as_deref(), Some("127.0.0.1:9090"));
    assert_eq!(
        cli.settings.allowed_hosts,
        Some(vec!["localhost".into(), "127.0.0.1".into()])
    );
    assert_eq!(cli.settings.write_enabled, Some(false));

    assert!(Cli::try_parse_from(["plomid-mcp"]).is_err());
    assert!(Cli::try_parse_from(["plomid-mcp", "serve"]).is_err());
}

#[test]
fn exposes_the_binary_name_and_version_through_the_public_facade() {
    let command = Cli::command();
    assert_eq!(command.get_name(), "plomid-mcp");
    assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));
    let _from_cli: fn(&Cli) -> anyhow::Result<crate::config::Config> =
        crate::config::Config::from_cli;
}
