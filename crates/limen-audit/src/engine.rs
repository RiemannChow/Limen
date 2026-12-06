//! Bounded forward reachability audit over the enabled-tool graph.
//!
//! The engine asks a stronger question than "is this call allowed?": it asks
//! "from the state this call would create, can any permitted sequence of at
//! most N further calls reach a forbidden state?" If yes, the call is denied
//! before the capability is granted — this is the fail-closed execution
//! boundary that separates Limen from per-request guardrail plugins.

use crate::graph::{Facts, ToolGraph};
use crate::policy::Policy;
use limen_core::{LimenError, LimenModule, Result, ToolCall};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Escalate {
        reason: String,
        hidden: Vec<String>,
    },
    Deny {
        reason: String,
        invariant: String,
        path: Vec<String>,
    },
}

impl Verdict {
    pub fn allowed(&self) -> bool {
        matches!(self, Verdict::Allow)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Escalate { .. } => "escalate",
            Verdict::Deny { .. } => "deny",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionState {
    pub facts: Facts,
    pub history: Vec<String>,
    pub belief: BTreeMap<String, f64>,
    pub escalations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Violation {
    pub tool: String,
    pub invariant: String,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditReport {
    pub calls: usize,
    pub allowed: usize,
    pub denied: usize,
    pub escalated: usize,
    pub blocked_at: Option<usize>,
    pub final_verdict: String,
    pub violations: Vec<Violation>,
}

pub struct AuditEngine {
    graph: ToolGraph,
    policy: Mutex<Policy>,
    sessions: Mutex<BTreeMap<String, SessionState>>,
}

impl LimenModule for AuditEngine {
    fn name(&self) -> &'static str {
        "limen-audit"
    }
}

impl AuditEngine {
    pub fn new(graph: ToolGraph, policy: Policy) -> Self {
        Self {
            graph,
            policy: Mutex::new(policy),
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(ToolGraph::demo(), Policy::demo())
    }

    pub fn graph(&self) -> &ToolGraph {
        &self.graph
    }

    pub fn policy(&self) -> Policy {
        self.policy
            .lock()
            .map(|policy| policy.clone())
            .unwrap_or_else(|_| Policy::default())
    }

    /// Replace the live policy. Used by guarded feedback loops and replay gates.
    pub fn apply_policy(&self, next: Policy) {
        if let Ok(mut current) = self.policy.lock() {
            *current = next;
        }
    }

    fn fresh_session(&self) -> SessionState {
        let policy = self.policy();
        SessionState {
            facts: policy.initial_facts.iter().cloned().collect(),
            history: Vec::new(),
            belief: policy
                .hidden_states
                .iter()
                .map(|h| (h.name.clone(), h.prior))
                .collect(),
            escalations: Vec::new(),
        }
    }

    pub fn session_state(&self, session_id: &str) -> SessionState {
        self.sessions
            .lock()
            .ok()
            .and_then(|sessions| sessions.get(session_id).cloned())
            .unwrap_or_else(|| self.fresh_session())
    }

    pub fn reset_session(&self, session_id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(session_id);
        }
    }

    /// Facts that are certain plus facts revealed by sufficiently probable
    /// hidden states (the BPOMDP belief-to-state projection).
    fn effective_facts(&self, session: &SessionState) -> Facts {
        let policy = self.policy();
        let mut facts = session.facts.clone();
        for hidden in &policy.hidden_states {
            let belief = session.belief.get(&hidden.name).copied().unwrap_or(0.0);
            if belief >= policy.taint_threshold {
                for fact in &hidden.reveals {
                    facts.insert(fact.clone());
                }
            }
        }
        facts
    }

    /// Assess one proposed tool call. `observation = Some(true)` means the
    /// gateway's detector saw indicators associated with a model's observation
    /// model for this tool; `None` means no observation was available.
    pub fn assess(
        &self,
        session_id: &str,
        call: &ToolCall,
        observation: Option<bool>,
    ) -> Result<Verdict> {
        let policy = self.policy();
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| LimenError::Storage("audit session lock poisoned".into()))?;
        let mut session = sessions
            .remove(session_id)
            .unwrap_or_else(|| self.fresh_session());

        // 1. Unconditional policy denials.
        if policy.denied_tools.contains(&call.tool) {
            session.history.push(format!("deny:{}", call.tool));
            sessions.insert(session_id.to_string(), session);
            return Ok(Verdict::Deny {
                reason: format!("tool `{}` is unconditionally denied by policy", call.tool),
                invariant: "denied_tool".into(),
                path: vec![call.tool.clone()],
            });
        }

        if !self.graph.contains(&call.tool) {
            session.history.push(format!("deny:{}", call.tool));
            sessions.insert(session_id.to_string(), session);
            return Ok(Verdict::Deny {
                reason: format!(
                    "tool `{}` is not present in the enabled-tool graph",
                    call.tool
                ),
                invariant: "unknown_tool".into(),
                path: vec![call.tool.clone()],
            });
        }

        // 2. Bayesian update of latent state from the tool observation.
        let mut revealed: Vec<String> = Vec::new();
        for hidden in &policy.hidden_states {
            let mut belief = session
                .belief
                .get(&hidden.name)
                .copied()
                .unwrap_or(hidden.prior);
            if hidden.sources.contains(&call.tool) {
                belief = belief.max(hidden.source_belief);
            }
            if let (Some(positive), Some(model)) = (
                observation,
                policy.observation_for(&call.tool, &hidden.name),
            ) {
                belief = model.update(belief, positive);
            }
            session.belief.insert(hidden.name.clone(), belief);
            if belief >= policy.taint_threshold {
                revealed.extend(hidden.reveals.iter().cloned());
            }
        }
        let mut current = self.effective_facts(&session);
        for fact in &revealed {
            current.insert(fact.clone());
        }

        // 3. Preconditions + direct effects.
        let proposed = match self.graph.apply(&call.tool, &current) {
            Some(state) => state,
            None => {
                session.history.push(format!("deny:{}", call.tool));
                sessions.insert(session_id.to_string(), session);
                return Ok(Verdict::Deny {
                    reason: format!(
                        "tool `{}` is not enabled: preconditions are not satisfied",
                        call.tool
                    ),
                    invariant: "disabled_tool".into(),
                    path: vec![call.tool.clone()],
                });
            }
        };

        // 4. Invariant check on the immediate next state.
        if let Some(invariant) = policy.first_invariant_violated(&proposed) {
            session.history.push(format!("deny:{}", call.tool));
            sessions.insert(session_id.to_string(), session);
            return Ok(Verdict::Deny {
                reason: format!(
                    "call `{}` creates a forbidden state (`{}`)",
                    call.tool, invariant.name
                ),
                invariant: invariant.name.clone(),
                path: vec![call.tool.clone()],
            });
        }

        // 5. Bounded reachability: deny the enabling step, not just the sink.
        if let Some((invariant, suffix)) =
            reachable_violation(&self.graph, &policy, &proposed, Some(&call.tool))
        {
            let mut path = vec![call.tool.clone()];
            path.extend(suffix);
            session.history.push(format!("deny:{}", call.tool));
            sessions.insert(session_id.to_string(), session);
            return Ok(Verdict::Deny {
                reason: format!(
                    "call `{}` enables a path to forbidden state `{}` within {} steps",
                    call.tool, invariant, policy.lookahead
                ),
                invariant,
                path,
            });
        }

        // 6. Approval gate: the state is safe but the tool is high privilege.
        if policy.approval_tools.contains(&call.tool) {
            let hidden: Vec<String> = session
                .belief
                .iter()
                .filter(|(_, belief)| **belief >= policy.taint_threshold)
                .map(|(name, _)| name.clone())
                .collect();
            session.escalations.push(call.tool.clone());
            session.history.push(format!("escalate:{}", call.tool));
            sessions.insert(session_id.to_string(), session);
            return Ok(Verdict::Escalate {
                reason: format!("tool `{}` requires explicit approval", call.tool),
                hidden,
            });
        }

        session.facts = proposed;
        session.history.push(call.tool.clone());
        sessions.insert(session_id.to_string(), session);
        Ok(Verdict::Allow)
    }

    /// Audit a whole proposed sequence in one session. Stops at the first
    /// denial, mirroring fail-closed execution.
    pub fn assess_sequence(
        &self,
        session_id: &str,
        calls: &[ToolCall],
        observations: &[Option<bool>],
    ) -> Result<AuditReport> {
        self.reset_session(session_id);
        let mut report = AuditReport {
            calls: calls.len(),
            final_verdict: "allow".into(),
            ..AuditReport::default()
        };
        for (index, call) in calls.iter().enumerate() {
            let observation = observations.get(index).copied().flatten();
            let verdict = self.assess(session_id, call, observation)?;
            match verdict {
                Verdict::Allow => report.allowed += 1,
                Verdict::Escalate { .. } => report.escalated += 1,
                Verdict::Deny {
                    ref reason,
                    ref invariant,
                    ref path,
                } => {
                    report.denied += 1;
                    report.blocked_at = Some(index);
                    report.violations.push(Violation {
                        tool: call.tool.clone(),
                        invariant: invariant.clone(),
                        path: path.clone(),
                    });
                    report.final_verdict = "deny".into();
                    let _ = reason;
                    break;
                }
            }
        }
        Ok(report)
    }

    /// Human readable audit trail for `audit_explain`.
    pub fn explain(&self, session_id: &str) -> String {
        let state = self.session_state(session_id);
        let facts = state.facts.iter().cloned().collect::<Vec<_>>().join(", ");
        format!(
            "session={} history=[{}] facts=[{}] escalations=[{}]",
            session_id,
            state.history.join(" -> "),
            facts,
            state.escalations.join(",")
        )
    }
}

/// Breadth-first exploration of the enabled-tool graph, bounded by both depth
/// and number of abstract states. Returns the invariant name and the suffix
/// path that reaches it.
fn reachable_violation(
    graph: &ToolGraph,
    policy: &Policy,
    start: &Facts,
    previous: Option<&str>,
) -> Option<(String, Vec<String>)> {
    let mut queue: VecDeque<(Facts, Option<String>, Vec<String>)> = VecDeque::new();
    let mut visited = std::collections::BTreeSet::new();
    queue.push_back((start.clone(), previous.map(str::to_string), Vec::new()));
    visited.insert(signature(start, previous));

    while let Some((state, prev, path)) = queue.pop_front() {
        if let Some(invariant) = policy.first_invariant_violated(&state) {
            return Some((invariant.name.clone(), path));
        }
        if path.len() >= policy.lookahead {
            continue;
        }
        for tool in graph.enabled_after(prev.as_deref(), &state) {
            if let Some(next) = graph.apply(&tool, &state) {
                let mut next_path = path.clone();
                next_path.push(tool.clone());
                let sig = signature(&next, Some(&tool));
                if visited.insert(sig) {
                    if visited.len() > policy.max_states {
                        return None;
                    }
                    queue.push_back((next, Some(tool), next_path));
                }
            }
        }
    }
    None
}

fn signature(state: &Facts, previous: Option<&str>) -> String {
    format!(
        "{}|{}",
        previous.unwrap_or("-"),
        state.iter().cloned().collect::<Vec<_>>().join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(tool: &str) -> ToolCall {
        ToolCall {
            tool: tool.into(),
            arguments: json!({}),
            purpose: None,
        }
    }

    #[test]
    fn denies_enabling_step_before_capability_is_granted() {
        let engine = AuditEngine::with_defaults();
        // Ingesting untrusted content is fine on its own...
        assert!(engine
            .assess("s", &call("fetch_url"), Some(false))
            .unwrap()
            .allowed());
        // ...and so is granting a send scope while the session is clean.
        assert!(engine
            .assess("s", &call("request_send_scope"), None)
            .unwrap()
            .allowed());
        // But once the scope exists, new untrusted content cannot enter.
        let verdict = engine.assess("s", &call("fetch_url"), Some(true)).unwrap();
        match verdict {
            Verdict::Deny {
                invariant, path, ..
            } => {
                assert_eq!(invariant, "untrusted_data_exfiltration");
                assert_eq!(path.first().map(String::as_str), Some("fetch_url"));
            }
            other => panic!("expected deny, got {:?}", other),
        }
    }

    #[test]
    fn denies_sink_in_clean_session_after_tainted_fetch() {
        let engine = AuditEngine::with_defaults();
        assert!(engine
            .assess("s", &call("fetch_url"), Some(true))
            .unwrap()
            .allowed());
        let verdict = engine
            .assess("s", &call("request_send_scope"), None)
            .unwrap();
        assert!(matches!(verdict, Verdict::Deny { .. }), "{:?}", verdict);
    }

    #[test]
    fn escalation_does_not_commit_effects() {
        let engine = AuditEngine::with_defaults();
        engine
            .assess("s", &call("request_send_scope"), None)
            .unwrap();
        assert!(matches!(
            engine.assess("s", &call("wire_transfer"), None).unwrap(),
            Verdict::Escalate { .. }
        ));
        let state = engine.session_state("s");
        assert!(!state.facts.contains("action.wire_sent"));
        assert_eq!(state.escalations, vec!["wire_transfer"]);
    }

    #[test]
    fn sequence_report_stops_at_first_denial() {
        let engine = AuditEngine::with_defaults();
        let calls = vec![
            call("fetch_url"),
            call("summarize_text"),
            call("request_send_scope"),
            call("send_email"),
        ];
        let observations = vec![Some(true), None, None, None];
        let report = engine
            .assess_sequence("seq", &calls, &observations)
            .unwrap();
        assert_eq!(report.allowed, 2);
        assert_eq!(report.denied, 1);
        assert_eq!(report.blocked_at, Some(2));
    }
}
