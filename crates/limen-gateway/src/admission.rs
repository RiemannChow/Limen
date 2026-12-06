//! Global admission control for multi-agent traffic.
//!
//! Per-task bus backpressure protects a single channel. This controller protects
//! the gateway itself: concurrent turns, cost ceiling, weighted ordering and
//! idempotent admission.

use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionConfig {
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: usize,
    #[serde(default = "default_cost_ceiling_usd")]
    pub cost_ceiling_usd: f64,
    #[serde(default)]
    pub weights: std::collections::BTreeMap<String, u32>,
}

fn default_max_concurrent() -> usize {
    32
}
fn default_cost_ceiling_usd() -> f64 {
    10.0
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            max_concurrent: default_max_concurrent(),
            cost_ceiling_usd: default_cost_ceiling_usd(),
            weights: std::collections::BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdmissionDecision {
    Admitted,
    Queued,
    Rejected,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdmissionOutcome {
    pub decision: AdmissionDecision,
    pub reason: String,
    pub position: usize,
    pub active: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AdmissionStats {
    pub active: usize,
    pub queued: usize,
    pub max_concurrent: usize,
    pub cost_ceiling_usd: f64,
    pub seen_keys: usize,
    pub next_agent: Option<String>,
}

#[derive(Debug, Clone)]
struct QueueEntry {
    agent: String,
    weight: u32,
}

#[derive(Debug, Default)]
struct AdmissionState {
    active: usize,
    queue: VecDeque<QueueEntry>,
    seen_keys: HashSet<String>,
}

#[derive(Debug, Default, Clone)]
pub struct AdmissionController {
    inner: Arc<AdmissionInner>,
}

#[derive(Debug, Default)]
struct AdmissionInner {
    config: AdmissionConfig,
    state: Mutex<AdmissionState>,
}

impl AdmissionController {
    pub fn new(config: AdmissionConfig) -> Self {
        Self {
            inner: Arc::new(AdmissionInner {
                config,
                state: Mutex::new(AdmissionState::default()),
            }),
        }
    }

    /// Admit, queue or reject one turn. The returned permit releases capacity
    /// when it drops, so early returns cannot leak slots.
    pub fn admit(
        &self,
        agent: &str,
        idempotency_key: Option<&str>,
        estimated_cost_usd: f64,
    ) -> (AdmissionOutcome, AdmissionPermit) {
        let mut state = match self.inner.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return (
                    AdmissionOutcome {
                        decision: AdmissionDecision::Rejected,
                        reason: "admission lock poisoned".into(),
                        position: 0,
                        active: 0,
                    },
                    AdmissionPermit::inactive(self),
                )
            }
        };

        if let Some(key) = idempotency_key {
            if !key.is_empty() && !state.seen_keys.insert(key.to_string()) {
                return (
                    AdmissionOutcome {
                        decision: AdmissionDecision::Rejected,
                        reason: format!("duplicate idempotency key `{key}`"),
                        position: 0,
                        active: state.active,
                    },
                    AdmissionPermit::inactive(self),
                );
            }
        }

        if estimated_cost_usd > self.inner.config.cost_ceiling_usd {
            return (
                AdmissionOutcome {
                    decision: AdmissionDecision::Rejected,
                    reason: format!(
                        "estimated cost ${:.6} exceeds ceiling ${:.6}",
                        estimated_cost_usd, self.inner.config.cost_ceiling_usd
                    ),
                    position: 0,
                    active: state.active,
                },
                AdmissionPermit::inactive(self),
            );
        }

        state.active = state.active.saturating_add(1);
        let (decision, position, reason) =
            if state.active <= self.inner.config.max_concurrent.max(1) {
                (AdmissionDecision::Admitted, 0, "slot available".to_string())
            } else {
                let weight = self.inner.config.weights.get(agent).copied().unwrap_or(1);
                let entry = QueueEntry {
                    agent: agent.to_string(),
                    weight,
                };
                let position = insert_by_weight(&mut state.queue, entry);
                (
                    AdmissionDecision::Queued,
                    position,
                    "concurrency limit reached".to_string(),
                )
            };
        let active = state.active;
        (
            AdmissionOutcome {
                decision,
                reason,
                position,
                active,
            },
            AdmissionPermit {
                controller: self.clone(),
                active: true,
            },
        )
    }

    fn release(&self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.active = state.active.saturating_sub(1);
            state.queue.pop_front();
        }
    }

    pub fn cost_ceiling(&self) -> f64 {
        self.inner.config.cost_ceiling_usd
    }

    pub fn stats(&self) -> AdmissionStats {
        self.inner
            .state
            .lock()
            .ok()
            .map(|state| AdmissionStats {
                active: state.active,
                queued: state.queue.len(),
                max_concurrent: self.inner.config.max_concurrent,
                cost_ceiling_usd: self.inner.config.cost_ceiling_usd,
                seen_keys: state.seen_keys.len(),
                next_agent: state.queue.front().map(|entry| entry.agent.clone()),
            })
            .unwrap_or_default()
    }
}

fn insert_by_weight(queue: &mut VecDeque<QueueEntry>, entry: QueueEntry) -> usize {
    let index = queue
        .iter()
        .position(|queued| queued.weight < entry.weight)
        .unwrap_or(queue.len());
    queue.insert(index, entry);
    index + 1
}

/// RAII guard that returns a concurrency slot when the turn finishes.
pub struct AdmissionPermit {
    controller: AdmissionController,
    active: bool,
}

impl AdmissionPermit {
    fn inactive(controller: &AdmissionController) -> Self {
        Self {
            controller: controller.clone(),
            active: false,
        }
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        if self.active {
            self.controller.release();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn admits_then_queues_and_releases() {
        let controller = AdmissionController::new(AdmissionConfig {
            max_concurrent: 1,
            ..AdmissionConfig::default()
        });
        let (first, permit) = controller.admit("a", None, 0.01);
        assert_eq!(first.decision, AdmissionDecision::Admitted);
        let (second, queued) = controller.admit("b", None, 0.01);
        assert_eq!(second.decision, AdmissionDecision::Queued);
        assert_eq!(second.position, 1);
        drop(permit);
        assert_eq!(controller.stats().queued, 0);
        drop(queued);
    }

    #[test]
    fn rejects_cost_above_ceiling() {
        let controller = AdmissionController::new(AdmissionConfig {
            cost_ceiling_usd: 0.05,
            ..AdmissionConfig::default()
        });
        let (outcome, _) = controller.admit("a", None, 0.06);
        assert_eq!(outcome.decision, AdmissionDecision::Rejected);
        assert!(outcome.reason.contains("ceiling"));
    }

    #[test]
    fn rejects_duplicate_idempotency_key() {
        let controller = AdmissionController::default();
        let (first, permit) = controller.admit("a", Some("key-1"), 0.01);
        assert_eq!(first.decision, AdmissionDecision::Admitted);
        let (second, duplicate) = controller.admit("a", Some("key-1"), 0.01);
        assert_eq!(second.decision, AdmissionDecision::Rejected);
        drop(permit);
        drop(duplicate);
    }

    #[test]
    fn higher_weight_is_queued_first() {
        let controller = AdmissionController::new(AdmissionConfig {
            max_concurrent: 1,
            weights: BTreeMap::from([("vip".to_string(), 5), ("normal".to_string(), 1)]),
            ..AdmissionConfig::default()
        });
        let (_, permit) = controller.admit("a", None, 0.01);
        let (low, low_permit) = controller.admit("normal", None, 0.01);
        let (high, high_permit) = controller.admit("vip", None, 0.01);
        assert_eq!(low.position, 1);
        assert_eq!(high.position, 1);
        drop(permit);
        drop(low_permit);
        drop(high_permit);
    }
}
