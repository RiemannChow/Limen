//! Per-agent budgets for token spend and estimated cost.

use crate::tenant::scoped_key;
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

    /// Tenant-scoped check. A limit may be configured with a scoped key
    /// (`tenant::agent`) or as a plain agent id shared across tenants.
    pub fn check_for(&self, tenant: &str, agent: &str, tokens: u64, cost_usd: f64) -> Result<()> {
        let key = scoped_key(tenant, agent);
        let limit = match self.limits.get(&key).or_else(|| self.limits.get(agent)) {
            Some(limit) => limit,
            None => return Ok(()),
        };
        let used = self.snapshot_one(&key);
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

    pub fn charge_for(&self, tenant: &str, agent: &str, tokens: u64, cost_usd: f64) {
        let key = scoped_key(tenant, agent);
        if !self.limits.contains_key(&key) && !self.limits.contains_key(agent) {
            return;
        }
        if let Ok(mut used) = self.used.lock() {
            let entry = used.entry(key).or_default();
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

    pub fn snapshot_for(&self, tenant: &str) -> BTreeMap<String, BudgetState> {
        let prefix = format!("{tenant}::");
        self.snapshot()
            .into_iter()
            .filter_map(|(key, state)| {
                key.strip_prefix(&prefix)
                    .map(|agent| (agent.to_string(), state))
            })
            .collect()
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
        assert!(ledger.check_for("default", "planner", 60, 0.2).is_ok());
        ledger.charge_for("default", "planner", 60, 0.2);
        assert!(ledger.check_for("default", "planner", 50, 0.1).is_err());
        assert!(ledger.check_for("default", "other", 10_000, 99.0).is_ok());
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
        assert!(ledger.check_for("default", "spender", 10, 0.6).is_err());
        assert!(ledger.snapshot().is_empty());
    }

    #[test]
    fn tenant_budgets_are_independent() {
        let ledger = BudgetLedger::new(BTreeMap::from([(
            "acme::planner".to_string(),
            AgentBudget {
                max_tokens: 100,
                max_cost_usd: 1.0,
            },
        )]));
        assert!(ledger.check_for("acme", "planner", 60, 0.2).is_ok());
        ledger.charge_for("acme", "planner", 60, 0.2);
        assert!(ledger.check_for("acme", "planner", 60, 0.2).is_err());
        assert!(ledger.check_for("beta", "planner", 10_000, 9.0).is_ok());
        assert!(ledger.snapshot_for("acme").contains_key("planner"));
        assert!(ledger.snapshot_for("beta").is_empty());
    }
}
