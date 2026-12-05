//! Mining execution history into signals an agent can learn from.

use crate::{Span, SpanKind, SpanStatus};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolStat {
    pub tool: String,
    pub calls: usize,
    pub failures: usize,
    pub denied: usize,
    pub success_rate: f64,
    pub avg_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailurePattern {
    /// Ordered tool sequence that appears in failing traces.
    pub sequence: Vec<String>,
    pub occurrences: usize,
    pub failures: usize,
    pub success_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningReport {
    pub generated_at_ms: u128,
    pub total_spans: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub by_status: BTreeMap<String, usize>,
    pub tools: Vec<ToolStat>,
    /// Tool n-grams ranked by how reliably they precede a failure.
    pub failure_patterns: Vec<FailurePattern>,
    pub total_cost_usd: f64,
    pub avg_duration_ms: f64,
    pub denial_reasons: Vec<String>,
}

pub fn build_report(spans: &[Span]) -> LearningReport {
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut tool_stats: BTreeMap<String, (usize, usize, usize, f64)> = BTreeMap::new();
    let mut pattern_totals: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut denial_reasons = BTreeSet::new();
    let mut traces: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut failing_traces: BTreeSet<String> = BTreeSet::new();
    let mut total_cost = 0.0f64;
    let mut total_duration = 0u64;

    for span in spans {
        *by_kind
            .entry(format!("{:?}", span.kind).to_ascii_lowercase())
            .or_insert(0) += 1;
        *by_status
            .entry(span.status.as_str().to_string())
            .or_insert(0) += 1;
        total_cost += span.cost_usd;
        total_duration += span.duration_ms;

        if span.status != SpanStatus::Ok {
            failing_traces.insert(span.trace_id.clone());
        }
        if span.status == SpanStatus::Denied && !span.message.is_empty() {
            denial_reasons.insert(span.message.clone());
        }

        if let Some(tool) = &span.tool {
            let entry = tool_stats.entry(tool.clone()).or_insert((0, 0, 0, 0.0));
            entry.0 += 1;
            if span.status == SpanStatus::Error {
                entry.1 += 1;
            }
            if span.status == SpanStatus::Denied {
                entry.2 += 1;
            }
            entry.3 += span.cost_usd;
            if span.kind == SpanKind::Tool {
                traces
                    .entry(span.trace_id.clone())
                    .or_default()
                    .push(tool.clone());
            }
        }
    }

    for tools in traces.values() {
        for window in [2usize, 3usize] {
            if tools.len() < window {
                continue;
            }
            for slice in tools.windows(window) {
                let key = slice.join("\u{1f}");
                let entry = pattern_totals.entry(key).or_insert((0, 0));
                entry.0 += 1;
            }
        }
    }
    for trace_id in &failing_traces {
        if let Some(tools) = traces.get(trace_id) {
            let mut seen = BTreeSet::new();
            for window in [2usize, 3usize] {
                if tools.len() < window {
                    continue;
                }
                for slice in tools.windows(window) {
                    seen.insert(slice.join("\u{1f}"));
                }
            }
            for key in seen {
                if let Some(entry) = pattern_totals.get_mut(&key) {
                    entry.1 += 1;
                }
            }
        }
    }

    let mut failure_patterns: Vec<FailurePattern> = pattern_totals
        .into_iter()
        .map(|(key, (occurrences, failures))| FailurePattern {
            sequence: key.split('\u{1f}').map(str::to_string).collect(),
            occurrences,
            failures,
            success_rate: if occurrences == 0 {
                0.0
            } else {
                (occurrences - failures) as f64 / occurrences as f64
            },
        })
        .filter(|pattern| pattern.failures > 0)
        .collect();
    failure_patterns.sort_by(|a, b| {
        b.failures
            .cmp(&a.failures)
            .then(b.occurrences.cmp(&a.occurrences))
            .then(a.sequence.cmp(&b.sequence))
    });
    failure_patterns.truncate(16);

    let mut tools: Vec<ToolStat> = tool_stats
        .into_iter()
        .map(|(tool, (calls, failures, denied, cost))| ToolStat {
            tool,
            calls,
            failures,
            denied,
            success_rate: if calls == 0 {
                0.0
            } else {
                (calls - failures - denied) as f64 / calls as f64
            },
            avg_cost_usd: if calls == 0 { 0.0 } else { cost / calls as f64 },
        })
        .collect();
    tools.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.tool.cmp(&b.tool)));

    LearningReport {
        generated_at_ms: limen_core::now_ms(),
        total_spans: spans.len(),
        by_kind,
        by_status,
        tools,
        failure_patterns,
        total_cost_usd: total_cost,
        avg_duration_ms: if spans.is_empty() {
            0.0
        } else {
            total_duration as f64 / spans.len() as f64
        },
        denial_reasons: denial_reasons.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool_span(trace: &str, tool: &str, status: SpanStatus) -> Span {
        let mut span = Span::new(trace, "agent", "session", "call", SpanKind::Tool, 1);
        span.tool = Some(tool.to_string());
        span.status = status;
        span.cost_usd = 0.01;
        span.duration_ms = 10;
        span
    }

    #[test]
    fn report_surfaces_failing_tool_sequence() {
        let spans = vec![
            tool_span("t1", "fetch_url", SpanStatus::Ok),
            tool_span("t1", "send_email", SpanStatus::Error),
            tool_span("t2", "fetch_url", SpanStatus::Ok),
            tool_span("t2", "send_email", SpanStatus::Ok),
        ];
        let report = build_report(&spans);
        assert_eq!(report.total_spans, 4);
        assert_eq!(report.tools.len(), 2);
        let pattern = report
            .failure_patterns
            .iter()
            .find(|p| p.sequence == vec!["fetch_url", "send_email"])
            .expect("pattern missing");
        assert_eq!(pattern.occurrences, 2);
        assert_eq!(pattern.failures, 1);
        assert_eq!(pattern.success_rate, 0.5);
    }
}
