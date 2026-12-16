//
// © 2026 PLOMID Technologies INDIA
//
// Startup ready-panel tests: secret-free plain rendering, palette output, and
// bounded ASCII wordmark.

use super::{LOGO_LINES, LOGO_MAX_LINES, render_ready};

#[test]
fn ready_panel_is_secret_free_and_plain_when_color_is_disabled() {
    let output = render_ready("STDIO", "awaiting MCP client", false);
    assert!(output.contains(LOGO_LINES[0]));
    assert!(output.contains("PLOMID-MCP"));
    assert!(output.contains("STDIO"));
    assert!(output.contains("accepting MCP messages on"));
    assert!(!output.contains('\u{1b}'));
    assert!(!output.contains("postgresql://"));
}

#[test]
fn ready_panel_uses_the_ecosystem_palette_when_requested() {
    let output = render_ready("Streamable HTTP", "https://127.0.0.1:8443/mcp", true);
    assert!(output.contains("\u{1b}[38;2;226;104;60m"));
    assert!(output.contains("Streamable HTTP"));
    assert!(output.contains("https://127.0.0.1:8443/mcp"));
}

#[test]
fn wordmark_is_ascii_and_stays_within_the_compact_line_limit() {
    assert!(LOGO_LINES.len() <= LOGO_MAX_LINES);
    assert!(LOGO_LINES.iter().all(|line| line.is_ascii()));
}
