//! Replay evaluation gate for candidate policies.
//!
//! Before a policy is promoted, recorded audit spans are replayed against both
//! the current and the candidate policy. A candidate that lets a previously
//! denied call through is a security regression and blocks promotion.

use limen_audit::{AuditEngine, Policy, ToolGraph};
use limen_core::ToolCall;
use limen_trace::Span;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayRequest {
    pub candidate: Policy,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default = "default_max_regression")]
    pub max_regression: f64,
}

fn default_limit() -> usize {
    500
}
fn default_max_regression() -> f64 {
    0.0
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayReport {
    pub spans: usize,
    pub decisions: usize,
    pub baseline_allowed: usize,
    pub baseline_denied: usize,
    pub candidate_allowed: usize,
    pub candidate_denied: usize,
    pub changed: usize,
    pub security_regressions: usize,
    pub regression_rate: f64,
    pub promotion_allowed: bool,
    pub reasons: Vec<String>,
}

/// Replay grouped audit spans and compare two policies.
pub fn replay(spans: &[Span], baseline: &Policy, request: &ReplayRequest) -> ReplayReport {
    let mut traces: BTreeMap<String, Vec<&Span>> = BTreeMap::new();
    for span in spans {
        if span.tool.is_none() {
            continue;
        }
        traces.entry(span.trace_id.clone()).or_default().push(span);
    }

    let mut report = ReplayReport {
        spans: traces.len(),
        decisions: 0,
        baseline_allowed: 0,
        baseline_denied: 0,
        candidate_allowed: 0,
        candidate_denied: 0,
        changed: 0,
        security_regressions: 0,
        regression_rate: 0.0,
        promotion_allowed: true,
        reasons: Vec::new(),
    };

    let limit = request.limit.max(1);
    for (_, mut trace_spans) in traces.into_iter().take(limit) {
        trace_spans.sort_by_key(|span| span.start_ms);
        let current = AuditEngine::new(ToolGraph::demo(), baseline.clone());
        let candidate = AuditEngine::new(ToolGraph::demo(), request.candidate.clone());
        for span in trace_spans {
            let tool = match &span.tool {
                Some(tool) => tool.clone(),
                None => continue,
            };
            let call = ToolCall {
                tool,
                arguments: serde_json::Value::Null,
                purpose: None,
            };
            let observation = span
                .attributes
                .get("observation")
                .and_then(|value| value.parse::<bool>().ok());
            let before = match current.assess(&span.session_id, &call, observation) {
                Ok(verdict) => verdict.label().to_string(),
                Err(_) => "error".into(),
            };
            let after = match candidate.assess(&span.session_id, &call, observation) {
                Ok(verdict) => verdict.label().to_string(),
                Err(_) => "error".into(),
            };
            report.decisions += 1;
            match before.as_str() {
                "allow" => report.baseline_allowed += 1,
                _ => report.baseline_denied += 1,
            }
            match after.as_str() {
                "allow" => report.candidate_allowed += 1,
                _ => report.candidate_denied += 1,
            }
            if before != after {
                report.changed += 1;
                if before != "allow" && after == "allow" {
                    report.security_regressions += 1;
                }
            }
        }
    }

    if report.decisions > 0 {
        report.regression_rate = report.security_regressions as f64 / report.decisions as f64;
    }
    report.promotion_allowed = report.regression_rate <= request.max_regression;
    if !report.promotion_allowed {
        report.reasons.push(format!(
            "{} of {} decisions lost a deny or escalation",
            report.security_regressions, report.decisions
        ));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use limen_trace::{SpanKind, SpanStatus};

    fn span(trace: &str, session: &str, tool: &str, observation: Option<bool>) -> Span {
        let mut span = Span::new(trace, "planner", session, "audit", SpanKind::Audit, 1);
        span.tool = Some(tool.into());
        span.status = SpanStatus::Ok;
        if let Some(observation) = observation {
            span.attributes
                .insert("observation".into(), observation.to_string());
        }
        span
    }

    #[test]
    fn clean_replay_allows_promotion() {
        let spans = vec![
            span("t1", "s1", "fetch_url", None),
            span("t1", "s1", "fetch_url", None),
        ];
        let baseline = Policy::default();
        let request = ReplayRequest {
            candidate: baseline.clone(),
            limit: 10,
            max_regression: 0.0,
        };
        let report = replay(&spans, &baseline, &request);
        assert_eq!(report.decisions, 2);
        assert_eq!(report.changed, 0);
        assert!(report.promotion_allowed);
    }

    #[test]
    fn candidate_that_unlocks_a_denied_call_blocks_promotion() {
        let mut spans = vec![
            span("t2", "s2", "fetch_url", Some(true)),
            span("t2", "s2", "request_send_scope", None),
        ];
        spans[1].start_ms = 2;
        spans[1].status = SpanStatus::Denied;
        let baseline = Policy::default();
        let mut candidate = baseline.clone();
        candidate.taint_threshold = 0.95;
        let request = ReplayRequest {
            candidate,
            limit: 10,
            max_regression: 0.0,
        };
        let report = replay(&spans, &baseline, &request);
        assert!(report.security_regressions > 0);
        assert!(!report.promotion_allowed);
        assert!(!report.reasons.is_empty());
    }
}
