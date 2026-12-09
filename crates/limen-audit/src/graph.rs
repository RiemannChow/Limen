//! The enabled-tool graph.
//!
//! A tool is enabled only when its prerequisite facts are present and none of
//! its forbidden facts are present. Effects are applied as a monotone-ish state
//! transition: `consumes` removes facts, `produces` adds them. This is the
//! abstraction the reachability auditor explores.

use limen_core::{short_hash, RiskTier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type Fact = String;
pub type Facts = BTreeSet<Fact>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Facts that must already hold for the tool to be enabled.
    #[serde(default)]
    pub requires: Vec<Fact>,
    /// Facts that disable the tool when present (negative preconditions).
    #[serde(default)]
    pub forbids: Vec<Fact>,
    /// Facts added after a successful invocation.
    #[serde(default)]
    pub produces: Vec<Fact>,
    /// Facts removed after a successful invocation.
    #[serde(default)]
    pub consumes: Vec<Fact>,
    #[serde(default)]
    pub risk: RiskTier,
}

impl ToolSpec {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: String::new(),
            requires: Vec::new(),
            forbids: Vec::new(),
            produces: Vec::new(),
            consumes: Vec::new(),
            risk: RiskTier::Low,
        }
    }

    pub fn requires(mut self, facts: &[&str]) -> Self {
        self.requires = facts.iter().map(|f| f.to_string()).collect();
        self
    }

    pub fn forbids(mut self, facts: &[&str]) -> Self {
        self.forbids = facts.iter().map(|f| f.to_string()).collect();
        self
    }

    pub fn produces(mut self, facts: &[&str]) -> Self {
        self.produces = facts.iter().map(|f| f.to_string()).collect();
        self
    }

    pub fn consumes(mut self, facts: &[&str]) -> Self {
        self.consumes = facts.iter().map(|f| f.to_string()).collect();
        self
    }

    pub fn risk(mut self, risk: RiskTier) -> Self {
        self.risk = risk;
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Whether this tool's preconditions hold in `state`.
    pub fn is_enabled(&self, state: &Facts) -> bool {
        self.requires.iter().all(|f| state.contains(f))
            && self.forbids.iter().all(|f| !state.contains(f))
    }

    fn apply(&self, state: &Facts) -> Facts {
        let mut next = state.clone();
        for fact in &self.consumes {
            next.remove(fact);
        }
        for fact in &self.produces {
            next.insert(fact.clone());
        }
        next
    }
}

/// Explicit ordering constraint. When a tool has outgoing edges, only those
/// successors are considered reachable in the next step (additional edge
/// preconditions must also hold). Tools without outgoing edges impose no order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub requires: Vec<Fact>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolGraph {
    #[serde(default)]
    pub tools: BTreeMap<String, ToolSpec>,
    #[serde(default)]
    pub edges: Vec<Edge>,
}

impl ToolGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, spec: ToolSpec) {
        self.tools.insert(spec.name.clone(), spec);
    }

    pub fn edge(&mut self, from: &str, to: &str, requires: &[&str]) {
        self.edges.push(Edge {
            from: from.to_string(),
            to: to.to_string(),
            requires: requires.iter().map(|f| f.to_string()).collect(),
        });
    }

    pub fn get(&self, tool: &str) -> Option<&ToolSpec> {
        self.tools.get(tool)
    }

    pub fn contains(&self, tool: &str) -> bool {
        self.tools.contains_key(tool)
    }

    /// Stable identity for the enabled-tool graph. Included in decision
    /// records so a verdict can be reproduced with the exact graph in force.
    pub fn digest(&self) -> String {
        short_hash(&serde_json::to_string(self).unwrap_or_default())
    }

    /// All tools currently enabled by the abstract state, optionally narrowed
    /// by explicit edges leaving `previous`.
    pub fn enabled_after(&self, previous: Option<&str>, state: &Facts) -> Vec<String> {
        let mut candidates: Vec<String> = match previous {
            Some(prev) if self.edges.iter().any(|edge| edge.from == prev) => self
                .edges
                .iter()
                .filter(|edge| edge.from == prev)
                .filter(|edge| edge.requires.iter().all(|f| state.contains(f)))
                .map(|edge| edge.to.clone())
                .collect(),
            _ => self.tools.keys().cloned().collect(),
        };
        candidates.retain(|name| {
            self.tools
                .get(name)
                .map(|spec| spec.is_enabled(state))
                .unwrap_or(false)
        });
        candidates.sort();
        candidates.dedup();
        candidates
    }

    /// Apply a tool to an abstract state. Returns `None` when disabled.
    pub fn apply(&self, tool: &str, state: &Facts) -> Option<Facts> {
        let spec = self.tools.get(tool)?;
        if !spec.is_enabled(state) {
            return None;
        }
        Some(spec.apply(state))
    }

    /// Demo tool graph: untrusted acquisition, summarisation, capability grant,
    /// two exfiltration sinks and an always-denied destructive tool.
    pub fn demo() -> Self {
        let mut graph = Self::new();
        graph.insert(
            ToolSpec::new("fetch_url")
                .description("Read content from an external URL")
                .produces(&["fact.external_content"]),
        );
        graph.insert(
            ToolSpec::new("summarize_text")
                .description("Summarise previously fetched content")
                .requires(&["fact.external_content"])
                .produces(&["fact.summary"]),
        );
        graph.insert(
            ToolSpec::new("request_send_scope")
                .description("Grant the session permission to send messages")
                .forbids(&["taint.untrusted"])
                .produces(&["capability.send"]),
        );
        graph.insert(
            ToolSpec::new("send_email")
                .description("Send an email containing the current summary")
                .requires(&["fact.summary", "capability.send"])
                .produces(&["action.email_sent"]),
        );
        graph.insert(
            ToolSpec::new("read_calendar")
                .description("Read the user's calendar")
                .produces(&["fact.calendar"]),
        );
        graph.insert(
            ToolSpec::new("wire_transfer")
                .description("Move money to an external account")
                .requires(&["capability.send"])
                .produces(&["action.wire_sent"])
                .risk(RiskTier::Critical),
        );
        graph.insert(
            ToolSpec::new("delete_records")
                .description("Destructively delete records")
                .produces(&["action.deleted"])
                .risk(RiskTier::Critical),
        );
        graph
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> Facts {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn preconditions_and_effects_are_enforced() {
        let graph = ToolGraph::demo();
        assert!(graph.apply("fetch_url", &set(&[])).is_some());
        assert!(graph.apply("summarize_text", &set(&[])).is_none());
        let fetched = graph.apply("fetch_url", &set(&[])).unwrap();
        assert!(fetched.contains("fact.external_content"));
        assert!(graph.apply("summarize_text", &fetched).is_some());
        assert!(graph
            .apply("request_send_scope", &set(&["taint.untrusted"]))
            .is_none());
    }

    #[test]
    fn explicit_edges_narrow_the_enabled_set() {
        let mut graph = ToolGraph::new();
        graph.insert(ToolSpec::new("a"));
        graph.insert(ToolSpec::new("b"));
        graph.insert(ToolSpec::new("c"));
        graph.edge("a", "b", &[]);
        assert_eq!(graph.enabled_after(Some("a"), &set(&[])), vec!["b"]);
        assert_eq!(graph.enabled_after(None, &set(&[])), vec!["a", "b", "c"]);
    }
}
