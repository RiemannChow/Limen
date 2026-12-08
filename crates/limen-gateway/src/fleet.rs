//! Fleet overview: per-agent execution statistics aggregated from live spans.
//!
//! The gateway already records a span per pipeline stage with the agent id,
//! tenant, status, tokens and cost. This module folds those spans into one row
//! per agent so operators can answer "which agent costs the most / gets denied
//! the most" without manually paging through traces.

use crate::budget::BudgetLedger;
use crate::pipeline::Gateway;
use limen_trace::Span;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentFleetRow {
    pub agent_id: String,
    /// Requests seen for this agent (one gateway span per request).
    pub requests: u64,
    pub allow: u64,
    pub deny: u64,
    pub escalate: u64,
    /// Requests rejected at admission/budget before the pipeline ran.
    pub rejected: u64,
    pub denial_rate: f64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_usd: f64,
    pub avg_duration_ms: f64,
    pub last_active_ms: u128,
    pub tenants: Vec<String>,
    pub top_tool: Option<String>,
    pub top_model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentFleet {
    pub generated_at_ms: u128,
    pub agents: Vec<AgentFleetRow>,
    pub total_requests: u64,
    pub total_cost_usd: f64,
}

#[derive(Default)]
struct Acc {
    requests: u64,
    allow: u64,
    deny: u64,
    escalate: u64,
    rejected: u64,
    tokens_in: u64,
    tokens_out: u64,
    cost_usd: f64,
    duration_sum: u64,
    duration_count: u64,
    last_active_ms: u128,
    tenants: BTreeSet<String>,
    tools: BTreeMap<String, u64>,
    models: BTreeMap<String, u64>,
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

fn is_terminal(span: &Span) -> bool {
    span.name == "gateway" || span.name == "admission"
}

fn decision_of(span: &Span) -> Option<&str> {
    span.attributes.get("decision").map(String::as_str)
}

/// Fold all recorded spans into per-agent rows. `all_spans` is a snapshot of
/// the trace store; the caller obtains it with an unfiltered query.
pub fn build_fleet(all_spans: &[Span], budgets: &BudgetLedger) -> AgentFleet {
    let mut accs: BTreeMap<String, Acc> = BTreeMap::new();
    for span in all_spans {
        let acc = accs.entry(span.agent_id.clone()).or_default();
        acc.last_active_ms = acc.last_active_ms.max(span.start_ms);
        if let Some(tenant) = span.attributes.get("tenant") {
            acc.tenants.insert(tenant.clone());
        }
        if let Some(tool) = span.tool.as_deref() {
            bump(&mut acc.tools, tool);
        }
        if let Some(model) = span.model.as_deref() {
            bump(&mut acc.models, model);
        }
        acc.tokens_in = acc.tokens_in.saturating_add(span.tokens_in);
        acc.tokens_out = acc.tokens_out.saturating_add(span.tokens_out);
        acc.cost_usd += span.cost_usd;
        acc.duration_sum = acc.duration_sum.saturating_add(span.duration_ms);
        acc.duration_count += 1;
        if is_terminal(span) {
            acc.requests += 1;
            match decision_of(span).unwrap_or("allow") {
                "deny" => acc.deny += 1,
                "escalate" => acc.escalate += 1,
                "rejected" => acc.rejected += 1,
                _ => acc.allow += 1,
            }
        }
    }

    // Agents that only have budget counters but no spans yet still show up.
    for key in budgets.snapshot().keys() {
        let agent = key.split("::").last().unwrap_or(key).to_string();
        accs.entry(agent).or_default();
    }

    let mut agents: Vec<AgentFleetRow> = accs
        .into_iter()
        .map(|(agent_id, acc)| {
            let denied = acc.deny + acc.rejected;
            let denial_rate = if acc.requests == 0 {
                0.0
            } else {
                denied as f64 / acc.requests as f64
            };
            let top_tool = acc
                .tools
                .into_iter()
                .max_by_key(|(_, count)| *count)
                .map(|(name, _)| name);
            let top_model = acc
                .models
                .into_iter()
                .max_by_key(|(_, count)| *count)
                .map(|(name, _)| name);
            AgentFleetRow {
                agent_id,
                requests: acc.requests,
                allow: acc.allow,
                deny: acc.deny,
                escalate: acc.escalate,
                rejected: acc.rejected,
                denial_rate,
                tokens_in: acc.tokens_in,
                tokens_out: acc.tokens_out,
                cost_usd: acc.cost_usd,
                avg_duration_ms: if acc.duration_count == 0 {
                    0.0
                } else {
                    acc.duration_sum as f64 / acc.duration_count as f64
                },
                last_active_ms: acc.last_active_ms,
                tenants: acc.tenants.into_iter().collect(),
                top_tool,
                top_model,
            }
        })
        .collect();
    agents.sort_by(|a, b| {
        b.cost_usd
            .partial_cmp(&a.cost_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.agent_id.cmp(&b.agent_id))
    });
    let total_requests = agents.iter().map(|row| row.requests).sum();
    let total_cost_usd = agents.iter().map(|row| row.cost_usd).sum();
    AgentFleet {
        generated_at_ms: limen_core::now_ms(),
        agents,
        total_requests,
        total_cost_usd,
    }
}

/// Snapshot helper used by the HTTP handler.
pub fn fleet_snapshot(gateway: &Gateway) -> AgentFleet {
    let spans = gateway.traces.query(&limen_trace::TraceQuery {
        limit: 100_000,
        ..Default::default()
    });
    build_fleet(&spans, &gateway.budgets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use limen_trace::{SpanKind, SpanStatus};

    fn span(
        agent: &str,
        name: &str,
        kind: SpanKind,
        status: SpanStatus,
        attrs: &[(&str, &str)],
    ) -> Span {
        let mut s = Span::new("tr", agent, "s", name, kind, 1000);
        s.status = status;
        s.duration_ms = 10;
        for (k, v) in attrs {
            s.attributes.insert(k.to_string(), v.to_string());
        }
        s
    }

    #[test]
    fn aggregates_decisions_tokens_and_cost_per_agent() {
        let spans = vec![
            span(
                "a",
                "gateway",
                SpanKind::Gateway,
                SpanStatus::Ok,
                &[("decision", "allow")],
            ),
            span("a", "route", SpanKind::Route, SpanStatus::Ok, &[]),
            span(
                "a",
                "gateway",
                SpanKind::Gateway,
                SpanStatus::Denied,
                &[("decision", "deny")],
            ),
            span(
                "b",
                "gateway",
                SpanKind::Gateway,
                SpanStatus::Ok,
                &[("decision", "allow")],
            ),
            span(
                "b",
                "admission",
                SpanKind::Gateway,
                SpanStatus::Denied,
                &[("decision", "deny")],
            ),
        ];
        let fleet = build_fleet(&spans, &BudgetLedger::default());
        assert_eq!(fleet.total_requests, 4);
        let a = fleet.agents.iter().find(|r| r.agent_id == "a").unwrap();
        assert_eq!(a.requests, 2);
        assert_eq!(a.allow, 1);
        assert_eq!(a.deny, 1);
        assert!((a.denial_rate - 0.5).abs() < 1e-9);
        let b = fleet.agents.iter().find(|r| r.agent_id == "b").unwrap();
        assert_eq!(b.requests, 2);
        assert_eq!(b.rejected, 0);
        assert_eq!(b.deny, 1);
    }

    #[test]
    fn costliest_agent_sorts_first() {
        let mut cheap = span(
            "cheap",
            "gateway",
            SpanKind::Gateway,
            SpanStatus::Ok,
            &[("decision", "allow")],
        );
        cheap.cost_usd = 0.1;
        let mut rich = span(
            "rich",
            "gateway",
            SpanKind::Gateway,
            SpanStatus::Ok,
            &[("decision", "allow")],
        );
        rich.cost_usd = 2.0;
        let fleet = build_fleet(&[cheap, rich], &BudgetLedger::default());
        assert_eq!(fleet.agents[0].agent_id, "rich");
        assert!((fleet.total_cost_usd - 2.1).abs() < 1e-9);
    }
}
