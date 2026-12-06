//! Per-agent budgets for token spend and estimated cost.

use limen_core::{LimenError, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Clone, serde::Deserialize, Serialize)]
pub struct AgentBudget {
    pub max_tokens: u64,
    pub max_cost_usd: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BudgetState {
    pub tokens: u64,
    pub cost_usd: f64,
}

#[derive(Debug, Default)]
pub struct BudgetLedger {
    limits: BTreeMap<String, AgentBudget>,
    used: Mutex<BTreeMap<String, BudgetState>>,
}

impl BudgetLedger {
    pub fn new(limits: BTreeMap<String, AgentBudget>) -> Self {
        Self {
            limits,
            used: Mutex::new(BTreeMap::new()),
        }
    }

    /// Fail closed when the next turn would exceed a configured limit.
    pub fn check(&self, agent: &str, tokens: u64, cost_usd: f64) -> Result<()> {
        let limit = match self.limits.get(agent) {
            Some(limit) => limit,
            None => return Ok(()),
        };
        let used = self.snapshot_one(agent);
        let next_tokens = used.tokens.saturating_add(tokens);
        let next_cost = used.cost_usd + cost_usd;
        if next_tokens > limit.max_tokens || next_cost > limit.max_cost_usd {
            return Err(LimenError::Capacity(format!(
                "budget exceeded for agent `{agent}`: {next_tokens}/{} tokens, ${:.6}/${:.6}",
                limit.max_tokens, next_cost, limit.max_cost_usd
            )));
        }
        Ok(())
    }

    pub fn charge(&self, agent: &str, tokens: u64, cost_usd: f64) {
        if !self.limits.contains_key(agent) {
            return;
        }
        if let Ok(mut used) = self.used.lock() {
            let entry = used.entry(agent.to_string()).or_default();
            entry.tokens = entry.tokens.saturating_add(tokens);
            entry.cost_usd += cost_usd;
        }
    }

    fn snapshot_one(&self, agent: &str) -> BudgetState {
        self.used
            .lock()
            .ok()
            .and_then(|used| used.get(agent).cloned())
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> BTreeMap<String, BudgetState> {
        self.used
            .lock()
            .ok()
            .map(|used| used.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_when_budget_would_be_exceeded() {
        let ledger = BudgetLedger::new(BTreeMap::from([(
            "planner".to_string(),
            AgentBudget {
                max_tokens: 100,
                max_cost_usd: 1.0,
            },
        )]));
        assert!(ledger.check("planner", 60, 0.2).is_ok());
        ledger.charge("planner", 60, 0.2);
        assert!(ledger.check("planner", 50, 0.1).is_err());
        assert!(ledger.check("other", 10_000, 99.0).is_ok());
    }

    #[test]
    fn cost_ceiling_is_enforced() {
        let ledger = BudgetLedger::new(BTreeMap::from([(
            "spender".to_string(),
            AgentBudget {
                max_tokens: 10_000,
                max_cost_usd: 0.5,
            },
        )]));
        assert!(ledger.check("spender", 10, 0.6).is_err());
        assert!(ledger.snapshot().is_empty());
    }
}
