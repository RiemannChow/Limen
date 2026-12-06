//! Guarded policy feedback derived from trace learning reports.
//!
//! The gateway already turns traces into learning signals. This module closes
//! the loop by turning repeated denials and failure patterns into bounded
//! threshold suggestions, with a cooldown so a single noisy report cannot
//! rewrite the live policy.

use limen_audit::Policy;
use limen_core::now_ms;
use limen_trace::LearningReport;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackConfig {
    #[serde(default = "default_min_denials")]
    pub min_denials: usize,
    #[serde(default = "default_step")]
    pub step: f64,
    #[serde(default = "default_min_threshold")]
    pub min_threshold: f64,
    #[serde(default = "default_max_threshold")]
    pub max_threshold: f64,
    #[serde(default = "default_cooldown_ms")]
    pub cooldown_ms: u128,
}

fn default_min_denials() -> usize {
    1
}
fn default_step() -> f64 {
    0.05
}
fn default_min_threshold() -> f64 {
    0.3
}
fn default_max_threshold() -> f64 {
    0.95
}
fn default_cooldown_ms() -> u128 {
    60_000
}

impl Default for FeedbackConfig {
    fn default() -> Self {
        Self {
            min_denials: default_min_denials(),
            step: default_step(),
            min_threshold: default_min_threshold(),
            max_threshold: default_max_threshold(),
            cooldown_ms: default_cooldown_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicySuggestion {
    pub field: String,
    pub current: f64,
    pub proposed: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedbackOutcome {
    pub suggestion: Option<PolicySuggestion>,
    pub applied: bool,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct PolicyFeedback {
    config: FeedbackConfig,
    last_applied_ms: Mutex<u128>,
}

impl PolicyFeedback {
    pub fn new(config: FeedbackConfig) -> Self {
        Self {
            config,
            last_applied_ms: Mutex::new(0),
        }
    }

    #[cfg(test)]
    pub fn config(&self) -> &FeedbackConfig {
        &self.config
    }

    /// Produce a bounded suggestion from a learning report.
    pub fn suggest(&self, report: &LearningReport, policy: &Policy) -> Option<PolicySuggestion> {
        let denials = report.by_status.get("denied").copied().unwrap_or(0);
        if denials < self.config.min_denials {
            return None;
        }
        let direction = if report.failure_patterns.is_empty() {
            1.0
        } else {
            -1.0
        };
        let proposed = (policy.taint_threshold + direction * self.config.step)
            .clamp(self.config.min_threshold, self.config.max_threshold);
        if (proposed - policy.taint_threshold).abs() < f64::EPSILON {
            return None;
        }
        Some(PolicySuggestion {
            field: "taint_threshold".into(),
            current: policy.taint_threshold,
            proposed,
            reason: if direction < 0.0 {
                format!(
                    "{denials} denials with failing tool sequences; lower sensitivity threshold"
                )
            } else {
                format!("{denials} denials without failure patterns; relax threshold slightly")
            },
        })
    }

    /// Apply a suggestion if the cooldown allows it.
    pub fn apply(&self, suggestion: &PolicySuggestion, policy: &mut Policy) -> bool {
        let now = now_ms();
        if let Ok(mut last) = self.last_applied_ms.lock() {
            if now.saturating_sub(*last) < self.config.cooldown_ms {
                return false;
            }
            if suggestion.field != "taint_threshold" {
                return false;
            }
            policy.taint_threshold = suggestion
                .proposed
                .clamp(self.config.min_threshold, self.config.max_threshold);
            *last = now;
            true
        } else {
            false
        }
    }

    pub fn run(
        &self,
        report: &LearningReport,
        policy: &mut Policy,
        should_apply: bool,
    ) -> FeedbackOutcome {
        let suggestion = self.suggest(report, policy);
        let applied = match (&suggestion, should_apply) {
            (Some(suggestion), true) => self.apply(suggestion, policy),
            _ => false,
        };
        let reason = if !should_apply {
            "suggestion only; apply flag not set".into()
        } else if !applied {
            "no suggestion or cooldown active".into()
        } else {
            "policy updated from trace feedback".into()
        };
        FeedbackOutcome {
            suggestion,
            applied,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use limen_trace::FailurePattern;
    use std::collections::BTreeMap;

    fn report(denials: usize, failures: bool) -> LearningReport {
        let mut by_status = BTreeMap::new();
        by_status.insert("denied".into(), denials);
        LearningReport {
            generated_at_ms: 1,
            total_spans: denials,
            by_kind: BTreeMap::new(),
            by_status,
            tools: Vec::new(),
            failure_patterns: if failures {
                vec![FailurePattern {
                    sequence: vec!["fetch_url".into(), "request_send_scope".into()],
                    occurrences: 2,
                    failures: 1,
                    success_rate: 0.5,
                }]
            } else {
                Vec::new()
            },
            total_cost_usd: 0.0,
            avg_duration_ms: 0.0,
            denial_reasons: Vec::new(),
        }
    }

    #[test]
    fn suggests_lower_threshold_when_failure_patterns_repeat() {
        let feedback = PolicyFeedback::new(FeedbackConfig::default());
        let policy = Policy::default();
        let suggestion = feedback.suggest(&report(3, true), &policy).unwrap();
        assert_eq!(suggestion.field, "taint_threshold");
        assert!(suggestion.proposed < policy.taint_threshold);
    }

    #[test]
    fn applies_suggestion_and_honours_cooldown() {
        let feedback = PolicyFeedback::new(FeedbackConfig::default());
        let mut policy = Policy::default();
        let suggestion = feedback.suggest(&report(2, true), &policy).unwrap();
        assert!(feedback.apply(&suggestion, &mut policy));
        assert!((policy.taint_threshold - suggestion.proposed).abs() < 1e-9);
        assert!(!feedback.apply(&suggestion, &mut policy));
    }

    #[test]
    fn respects_bounds() {
        let feedback = PolicyFeedback::new(FeedbackConfig {
            step: 5.0,
            cooldown_ms: 0,
            ..FeedbackConfig::default()
        });
        let mut policy = Policy::default();
        let suggestion = feedback.suggest(&report(1, true), &policy).unwrap();
        assert!(suggestion.proposed >= feedback.config().min_threshold);
        assert!(feedback.apply(&suggestion, &mut policy));
        assert!(policy.taint_threshold >= feedback.config().min_threshold);
    }
}
