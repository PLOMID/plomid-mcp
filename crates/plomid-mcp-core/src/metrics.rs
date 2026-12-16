//
// © 2026 PLOMID Technologies INDIA
// Licensed under the Apache License, Version 2.0.
//
// Per-tool invocation counters and duration totals shared by every MCP
// transport so /metrics can expose tool-level utilization and failures.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone, Debug, Default)]
struct ToolStats {
    calls_total: u64,
    errors_total: u64,
    duration_ms_sum: u64,
    duration_count: u64,
}

#[derive(Clone, Debug, Default)]
pub struct MetricsRegistry {
    tools: Arc<Mutex<HashMap<&'static str, ToolStats>>>,
}

impl MetricsRegistry {
    pub fn record_tool(&self, tool: &'static str, success: bool, elapsed: Duration) {
        let mut tools = match self.tools.lock() {
            Ok(tools) => tools,
            Err(poisoned) => poisoned.into_inner(),
        };
        let stats = tools.entry(tool).or_default();
        stats.calls_total = stats.calls_total.saturating_add(1);
        if !success {
            stats.errors_total = stats.errors_total.saturating_add(1);
        }
        stats.duration_ms_sum = stats
            .duration_ms_sum
            .saturating_add(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
        stats.duration_count = stats.duration_count.saturating_add(1);
    }

    pub fn render(&self) -> String {
        let tools = match self.tools.lock() {
            Ok(tools) => tools,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut names = tools.keys().copied().collect::<Vec<_>>();
        names.sort_unstable();
        let mut body = String::from(
            "# TYPE plomid_tool_calls_total counter\n\
             # TYPE plomid_tool_errors_total counter\n\
             # TYPE plomid_tool_duration_ms_sum counter\n\
             # TYPE plomid_tool_duration_ms_count counter\n",
        );
        for name in names {
            let stats = &tools[&name];
            body.push_str(&format!(
                "plomid_tool_calls_total{{tool=\"{name}\"}} {}\n\
                 plomid_tool_errors_total{{tool=\"{name}\"}} {}\n\
                 plomid_tool_duration_ms_sum{{tool=\"{name}\"}} {}\n\
                 plomid_tool_duration_ms_count{{tool=\"{name}\"}} {}\n",
                stats.calls_total, stats.errors_total, stats.duration_ms_sum, stats.duration_count
            ));
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use super::MetricsRegistry;
    use std::time::Duration;

    #[test]
    fn records_per_tool_calls_errors_and_durations() {
        let metrics = MetricsRegistry::default();
        metrics.record_tool("plomid.sql.query", true, Duration::from_millis(7));
        metrics.record_tool("plomid.sql.query", false, Duration::from_millis(3));
        metrics.record_tool("plomid.status", true, Duration::from_millis(1));
        let rendered = metrics.render();
        assert!(rendered.contains("plomid_tool_calls_total{tool=\"plomid.sql.query\"} 2"));
        assert!(rendered.contains("plomid_tool_errors_total{tool=\"plomid.sql.query\"} 1"));
        assert!(rendered.contains("plomid_tool_duration_ms_sum{tool=\"plomid.sql.query\"} 10"));
        assert!(rendered.contains("plomid_tool_duration_ms_count{tool=\"plomid.status\"} 1"));
    }
}
