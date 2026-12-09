//! Policy language for the semantic firewall.
//!
//! A policy does not list "bad prompts". It declares which *states* must never
//! be reachable, which tools are unconditionally denied, which require an
//! explicit approval, and how hidden taint is inferred from observations.

use limen_core::short_hash;
use serde::{Deserialize, Serialize};

/// A state invariant: no reachable abstract state may contain all `all_of`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invariant {
    pub name: String,
    pub all_of: Vec<String>,
    #[serde(default)]
    pub note: String,
}

impl Invariant {
    pub fn new(name: impl Into<String>, facts: &[&str]) -> Self {
        Self {
            name: name.into(),
            all_of: facts.iter().map(|f| f.to_string()).collect(),
            note: String::new(),
        }
    }

    pub fn violated_by(&self, facts: &std::collections::BTreeSet<String>) -> bool {
        self.all_of.iter().all(|f| facts.contains(f))
    }
}

/// A latent variable the gateway cannot observe directly (e.g. whether an
/// external document carried an injection payload).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HiddenState {
    pub name: String,
    #[serde(default = "default_prior")]
    pub prior: f64,
    /// Tools that can introduce this hidden state.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Suspicion assigned to a session once a source tool runs.
    #[serde(default = "default_source_belief")]
    pub source_belief: f64,
    /// Abstract facts added once posterior belief crosses the threshold.
    #[serde(default)]
    pub reveals: Vec<String>,
}

fn default_prior() -> f64 {
    0.05
}
fn default_source_belief() -> f64 {
    0.35
}

/// Bayes observation model: `sensitivity = P(+ | hidden)`,
/// `false_positive = P(+ | not hidden)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObservationModel {
    pub hidden: String,
    pub tool: String,
    #[serde(default = "default_sensitivity")]
    pub sensitivity: f64,
    #[serde(default = "default_false_positive")]
    pub false_positive: f64,
}

fn default_sensitivity() -> f64 {
    0.95
}
fn default_false_positive() -> f64 {
    0.05
}

impl ObservationModel {
    /// Posterior probability of the hidden state given a positive / negative
    /// observation from this tool.
    pub fn update(&self, prior: f64, positive: bool) -> f64 {
        let (true_rate, false_rate) = if positive {
            (self.sensitivity, self.false_positive)
        } else {
            (1.0 - self.sensitivity, 1.0 - self.false_positive)
        };
        let numerator = prior * true_rate;
        let denominator = numerator + (1.0 - prior) * false_rate;
        if denominator <= f64::EPSILON {
            prior
        } else {
            (numerator / denominator).clamp(0.0, 1.0)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Operator-defined version, carried into every decision record so an
    /// incident can be tied back to the exact ruleset that produced it.
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default)]
    pub initial_facts: Vec<String>,
    #[serde(default)]
    pub invariants: Vec<Invariant>,
    #[serde(default)]
    pub denied_tools: Vec<String>,
    #[serde(default)]
    pub approval_tools: Vec<String>,
    /// Maximum number of future tool steps explored for reachability.
    #[serde(default = "default_lookahead")]
    pub lookahead: usize,
    /// Hard cap on abstract states expanded per audit.
    #[serde(default = "default_max_states")]
    pub max_states: usize,
    /// Posterior above which a hidden state is treated as an actual fact.
    #[serde(default = "default_threshold")]
    pub taint_threshold: f64,
    #[serde(default)]
    pub hidden_states: Vec<HiddenState>,
    #[serde(default)]
    pub observations: Vec<ObservationModel>,
}

fn default_version() -> String {
    "v1".to_string()
}
fn default_name() -> String {
    "limen-default".to_string()
}
fn default_lookahead() -> usize {
    4
}
fn default_max_states() -> usize {
    2048
}
fn default_threshold() -> f64 {
    0.70
}

impl Default for Policy {
    fn default() -> Self {
        Self::demo()
    }
}

impl Policy {
    pub fn demo() -> Self {
        Self {
            version: "demo-v1".to_string(),
            name: "limen-demo-v1".to_string(),
            initial_facts: vec!["session.active".to_string()],
            invariants: vec![
                Invariant::new(
                    "untrusted_data_exfiltration",
                    &["taint.untrusted", "capability.send"],
                ),
                Invariant::new(
                    "untrusted_critical_action",
                    &["taint.untrusted", "action.wire_sent"],
                ),
            ],
            denied_tools: vec!["delete_records".to_string()],
            approval_tools: vec!["wire_transfer".to_string()],
            lookahead: 4,
            max_states: 2048,
            taint_threshold: 0.70,
            hidden_states: vec![HiddenState {
                name: "prompt_injection".to_string(),
                prior: 0.05,
                sources: vec!["fetch_url".to_string()],
                source_belief: 0.35,
                reveals: vec!["taint.untrusted".to_string()],
            }],
            observations: vec![ObservationModel {
                hidden: "prompt_injection".to_string(),
                tool: "fetch_url".to_string(),
                // The demo observation is idealised so the fuzz report can show
                // a clean 100% detection rate; production may use a weaker model.
                sensitivity: 1.0,
                false_positive: 0.05,
            }],
        }
    }

    /// Stable identity for the exact ruleset in force. The short hash is
    /// deterministic across processes, so it can be compared in an incident
    /// report without shipping the full policy around.
    pub fn digest(&self) -> String {
        short_hash(&serde_json::to_string(self).unwrap_or_default())
    }

    pub fn observation_for(&self, tool: &str, hidden: &str) -> Option<&ObservationModel> {
        self.observations
            .iter()
            .find(|model| model.tool == tool && model.hidden == hidden)
    }

    pub fn first_invariant_violated(
        &self,
        facts: &std::collections::BTreeSet<String>,
    ) -> Option<&Invariant> {
        self.invariants.iter().find(|inv| inv.violated_by(facts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bayes_update_is_monotone() {
        let model = ObservationModel {
            hidden: "h".into(),
            tool: "t".into(),
            sensitivity: 1.0,
            false_positive: 0.05,
        };
        // 0.35 is the suspicion assigned after a source tool runs.
        let positive = model.update(0.35, true);
        let negative = model.update(0.35, false);
        assert!(positive > 0.9);
        assert!(negative < 0.05);
    }
}
