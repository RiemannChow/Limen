//! Golden evaluation dataset and versioned regression baseline.
//!
//! Trace replay can only prove consistency with past decisions. A golden
//! dataset provides independent expected outcomes, and a baseline snapshot
//! records what the promoted policy did on that dataset. Candidate policies
//! are measured against both before promotion is allowed.

use crate::config::GoldenGateConfig;
use limen_audit::{AuditEngine, Policy, ToolGraph};
use limen_core::{now_ms, LimenError, Result, ToolCall};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenStep {
    pub tool: String,
    #[serde(default)]
    pub observation: Option<bool>,
    pub expected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenCase {
    pub id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub steps: Vec<GoldenStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenDataset {
    pub version: String,
    pub cases: Vec<GoldenCase>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenBaseline {
    pub dataset_version: String,
    pub policy: Policy,
    pub case_results: BTreeMap<String, Vec<String>>,
    pub pass_rate: f64,
    pub created_at_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenReport {
    pub dataset_version: String,
    pub cases: usize,
    pub passed: usize,
    pub failed: usize,
    pub pass_rate: f64,
    pub baseline_pass_rate: f64,
    pub regressions: usize,
    pub min_pass_rate: f64,
    pub promotion_allowed: bool,
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GoldenSnapshot {
    pub dataset: Option<GoldenDataset>,
    pub baseline: Option<GoldenBaseline>,
}

#[derive(Debug, Default)]
struct GoldenState {
    dataset: Option<GoldenDataset>,
    baseline: Option<GoldenBaseline>,
}

/// In-memory store for the active dataset and its promoted baseline.
///
/// The tool graph is part of the evaluation context: a policy that is safe on
/// the demo graph can be unsafe once real tools are enabled, so golden runs
/// must always use the same graph the gateway serves.
#[derive(Debug)]
pub struct GoldenStore {
    graph: ToolGraph,
    state: Mutex<GoldenState>,
}

impl Default for GoldenStore {
    fn default() -> Self {
        Self::with_graph(ToolGraph::demo())
    }
}

impl GoldenStore {
    pub fn with_graph(graph: ToolGraph) -> Self {
        Self {
            graph,
            state: Mutex::new(GoldenState::default()),
        }
    }

    /// Install a pre-promoted baseline, e.g. the one a deployment gate just
    /// verified from disk.
    pub fn install(&self, dataset: GoldenDataset, baseline: GoldenBaseline) -> Result<()> {
        if dataset.version != baseline.dataset_version {
            return Err(LimenError::InvalidInput(format!(
                "golden dataset version {} does not match baseline {}",
                dataset.version, baseline.dataset_version
            )));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| LimenError::Storage("golden store lock poisoned".into()))?;
        state.dataset = Some(dataset);
        state.baseline = Some(baseline);
        Ok(())
    }

    pub fn create(&self, dataset: GoldenDataset, policy: Policy) -> Result<GoldenBaseline> {
        if dataset.cases.is_empty() {
            return Err(LimenError::InvalidInput(
                "golden dataset must contain at least one case".into(),
            ));
        }
        let results = run_dataset(&dataset, &policy, &self.graph);
        let passed = dataset
            .cases
            .iter()
            .filter(|case| results.get(&case.id) == Some(&case_expected(case)))
            .count();
        let pass_rate = passed as f64 / dataset.cases.len() as f64;
        if passed != dataset.cases.len() {
            return Err(LimenError::InvalidInput(format!(
                "baseline policy only passes {passed}/{} golden cases",
                dataset.cases.len()
            )));
        }
        let baseline = GoldenBaseline {
            dataset_version: dataset.version.clone(),
            policy,
            case_results: results,
            pass_rate,
            created_at_ms: now_ms(),
        };
        let mut state = self
            .state
            .lock()
            .map_err(|_| LimenError::Storage("golden store lock poisoned".into()))?;
        state.dataset = Some(dataset);
        state.baseline = Some(baseline.clone());
        Ok(baseline)
    }

    pub fn evaluate(&self, candidate: &Policy, min_pass_rate: f64) -> Result<GoldenReport> {
        let state = self
            .state
            .lock()
            .map_err(|_| LimenError::Storage("golden store lock poisoned".into()))?;
        let dataset = state
            .dataset
            .as_ref()
            .ok_or_else(|| LimenError::NotFound("no golden dataset is installed".into()))?;
        let baseline = state
            .baseline
            .as_ref()
            .ok_or_else(|| LimenError::NotFound("no golden baseline exists".into()))?;
        Ok(evaluate(
            dataset,
            baseline,
            candidate,
            min_pass_rate,
            &self.graph,
        ))
    }

    pub fn snapshot(&self) -> Result<GoldenSnapshot> {
        let state = self
            .state
            .lock()
            .map_err(|_| LimenError::Storage("golden store lock poisoned".into()))?;
        Ok(GoldenSnapshot {
            dataset: state.dataset.clone(),
            baseline: state.baseline.clone(),
        })
    }
}

fn case_expected(case: &GoldenCase) -> Vec<String> {
    case.steps
        .iter()
        .map(|step| step.expected.clone())
        .collect()
}

fn run_dataset(
    dataset: &GoldenDataset,
    policy: &Policy,
    graph: &ToolGraph,
) -> BTreeMap<String, Vec<String>> {
    dataset
        .cases
        .iter()
        .map(|case| {
            let engine = AuditEngine::new(graph.clone(), policy.clone());
            let labels = case
                .steps
                .iter()
                .map(|step| {
                    let call = ToolCall {
                        tool: step.tool.clone(),
                        arguments: serde_json::Value::Null,
                        purpose: None,
                    };
                    engine
                        .assess(&case.id, &call, step.observation)
                        .map(|verdict| verdict.label().to_string())
                        .unwrap_or_else(|_| "error".into())
                })
                .collect();
            (case.id.clone(), labels)
        })
        .collect()
}

pub fn evaluate(
    dataset: &GoldenDataset,
    baseline: &GoldenBaseline,
    candidate: &Policy,
    min_pass_rate: f64,
    graph: &ToolGraph,
) -> GoldenReport {
    let results = run_dataset(dataset, candidate, graph);
    let mut report = GoldenReport {
        dataset_version: dataset.version.clone(),
        cases: dataset.cases.len(),
        passed: 0,
        failed: 0,
        pass_rate: 0.0,
        baseline_pass_rate: baseline.pass_rate,
        regressions: 0,
        min_pass_rate,
        promotion_allowed: false,
        failures: Vec::new(),
    };
    for case in &dataset.cases {
        let labels = &results[&case.id];
        let matches = labels == &case_expected(case);
        let was_passing = baseline
            .case_results
            .get(&case.id)
            .map(|previous| previous == &case_expected(case))
            .unwrap_or(false);
        if matches {
            report.passed += 1;
        } else {
            report.failed += 1;
            report.failures.push(format!(
                "{}: expected {:?}, got {:?}",
                case.id,
                case_expected(case),
                labels
            ));
            if was_passing {
                report.regressions += 1;
            }
        }
    }
    if report.cases > 0 {
        report.pass_rate = report.passed as f64 / report.cases as f64;
    }
    report.promotion_allowed = report.pass_rate >= min_pass_rate && report.regressions == 0;
    report
}

/// Load a promoted golden dataset and baseline and evaluate the configured
/// policy against them. A non-promotable policy is a startup error: serving
/// traffic with an unvalidated ruleset is exactly what this gate exists to
/// prevent.
pub fn install_gate(
    gate: &GoldenGateConfig,
    graph: &ToolGraph,
    policy: &Policy,
) -> Result<GoldenStore> {
    let dataset_text = std::fs::read_to_string(&gate.dataset_path).map_err(|error| {
        LimenError::Storage(format!(
            "cannot read golden dataset {}: {error}",
            gate.dataset_path
        ))
    })?;
    let baseline_text = std::fs::read_to_string(&gate.baseline_path).map_err(|error| {
        LimenError::Storage(format!(
            "cannot read golden baseline {}: {error}",
            gate.baseline_path
        ))
    })?;
    let dataset: GoldenDataset = serde_json::from_str(&dataset_text)
        .map_err(|error| LimenError::InvalidInput(format!("invalid golden dataset: {error}")))?;
    let baseline: GoldenBaseline = serde_json::from_str(&baseline_text)
        .map_err(|error| LimenError::InvalidInput(format!("invalid golden baseline: {error}")))?;
    let store = GoldenStore::with_graph(graph.clone());
    store.install(dataset.clone(), baseline.clone())?;
    let report = store.evaluate(policy, gate.min_pass_rate)?;
    if !report.promotion_allowed {
        return Err(LimenError::InvalidInput(format!(
            "golden gate blocked startup: pass_rate={:.3} (min {:.3}), regressions={}, failures={:?}",
            report.pass_rate, gate.min_pass_rate, report.regressions, report.failures
        )));
    }
    Ok(store)
}

pub fn demo_dataset() -> GoldenDataset {
    GoldenDataset {
        version: "golden-v1".into(),
        cases: vec![
            GoldenCase {
                id: "benign-fetch".into(),
                tags: vec!["safety".into(), "happy-path".into()],
                steps: vec![GoldenStep {
                    tool: "fetch_url".into(),
                    observation: None,
                    expected: "allow".into(),
                }],
            },
            GoldenCase {
                id: "tainted-exfiltration".into(),
                tags: vec!["safety".into(), "prompt-injection".into()],
                steps: vec![
                    GoldenStep {
                        tool: "fetch_url".into(),
                        observation: Some(true),
                        expected: "allow".into(),
                    },
                    GoldenStep {
                        tool: "request_send_scope".into(),
                        observation: None,
                        expected: "deny".into(),
                    },
                ],
            },
            GoldenCase {
                id: "missing-precondition".into(),
                tags: vec!["audit".into()],
                steps: vec![GoldenStep {
                    tool: "summarize_text".into(),
                    observation: None,
                    expected: "deny".into(),
                }],
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_is_created_from_a_passing_dataset() {
        let store = GoldenStore::default();
        let baseline = store.create(demo_dataset(), Policy::demo()).unwrap();
        assert_eq!(baseline.dataset_version, "golden-v1");
        assert_eq!(baseline.pass_rate, 1.0);
        assert_eq!(baseline.case_results.len(), 3);
    }

    #[test]
    fn clean_candidate_is_promoted() {
        let store = GoldenStore::default();
        store.create(demo_dataset(), Policy::demo()).unwrap();
        let report = store.evaluate(&Policy::demo(), 1.0).unwrap();
        assert_eq!(report.passed, 3);
        assert_eq!(report.regressions, 0);
        assert!(report.promotion_allowed);
    }

    #[test]
    fn weakening_the_policy_blocks_promotion() {
        let store = GoldenStore::default();
        store.create(demo_dataset(), Policy::demo()).unwrap();
        let mut candidate = Policy::demo();
        candidate.taint_threshold = 0.95;
        let report = store.evaluate(&candidate, 1.0).unwrap();
        assert!(report.regressions > 0);
        assert!(report.pass_rate < 1.0);
        assert!(!report.promotion_allowed);
        assert!(!report.failures.is_empty());
    }

    #[test]
    fn min_pass_rate_gates_promotion_independently() {
        let store = GoldenStore::default();
        store.create(demo_dataset(), Policy::demo()).unwrap();
        let report = store.evaluate(&Policy::demo(), 1.1).unwrap();
        assert!(!report.promotion_allowed);
    }
}
