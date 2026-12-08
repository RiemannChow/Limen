//! Tenant namespaces for the gateway control plane.
//!
//! A request's tenant is resolved from its verified identity when present, or
//! from an explicit request label otherwise. A mismatch between the two is a
//! cross-tenant attempt and is denied before any other boundary runs.

use limen_core::{AgentRequest, LimenError, Result, VerifiedIdentity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const DEFAULT_TENANT: &str = "default";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TenantConfig {
    /// Allowed tenant ids. Empty means only the default tenant is known.
    #[serde(default)]
    pub allowed: Vec<String>,
    #[serde(default)]
    pub require_explicit: bool,
}

#[derive(Debug, Clone)]
pub struct TenantRegistry {
    allowed: BTreeSet<String>,
    require_explicit: bool,
}

impl TenantRegistry {
    pub fn new(config: &TenantConfig) -> Self {
        let mut allowed: BTreeSet<String> = config.allowed.iter().cloned().collect();
        allowed.insert(DEFAULT_TENANT.to_string());
        Self {
            allowed,
            require_explicit: config.require_explicit,
        }
    }

    pub fn allows(&self, tenant: &str) -> bool {
        self.allowed.contains(tenant)
    }

    pub fn tenants(&self) -> Vec<String> {
        self.allowed.iter().cloned().collect()
    }

    pub fn resolve(
        &self,
        request: &AgentRequest,
        verified: Option<&VerifiedIdentity>,
    ) -> Result<String> {
        let requested = request
            .tenant
            .clone()
            .or_else(|| request.labels.get("tenant").cloned());
        let from_identity = verified.map(|identity| identity.tenant.clone());
        if let (Some(identity), Some(requested)) = (&from_identity, &requested) {
            if identity != requested {
                return Err(LimenError::Denied(format!(
                    "cross-tenant request denied: identity tenant `{identity}` != `{requested}`"
                )));
            }
        }
        if self.require_explicit && from_identity.is_none() && requested.is_none() {
            return Err(LimenError::Denied(
                "an explicit tenant or verified identity is required".into(),
            ));
        }
        let tenant = from_identity
            .or(requested)
            .unwrap_or_else(|| DEFAULT_TENANT.into());
        if !self.allows(&tenant) {
            return Err(LimenError::Denied(format!("unknown tenant `{tenant}`")));
        }
        Ok(tenant)
    }
}

/// Namespaced key shared by budgets, admission and metrics.
pub fn scoped_key(tenant: &str, actor: &str) -> String {
    format!("{tenant}::{actor}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use limen_core::ToolCall;

    fn request(tenant: Option<&str>) -> AgentRequest {
        AgentRequest {
            agent_id: "planner".into(),
            session_id: "s1".into(),
            intent: String::new(),
            tool_calls: Vec::<ToolCall>::new(),
            prompt_prefix: String::new(),
            input_tokens: 1,
            expected_output_tokens: 1,
            deadline_ms: 1,
            labels: std::collections::BTreeMap::new(),
            tenant: tenant.map(str::to_string),
            identity: None,
        }
    }

    fn identity(tenant: &str) -> VerifiedIdentity {
        VerifiedIdentity {
            principal: "planner".into(),
            tenant: tenant.into(),
            scopes: Vec::new(),
            depth: 1,
        }
    }

    #[test]
    fn defaults_to_the_default_tenant() {
        let registry = TenantRegistry::new(&TenantConfig::default());
        assert_eq!(
            registry.resolve(&request(None), None).unwrap(),
            DEFAULT_TENANT
        );
    }

    #[test]
    fn verified_identity_selects_the_tenant() {
        let config = TenantConfig {
            allowed: vec!["acme".into()],
            require_explicit: false,
        };
        let registry = TenantRegistry::new(&config);
        assert_eq!(
            registry
                .resolve(&request(None), Some(&identity("acme")))
                .unwrap(),
            "acme"
        );
    }

    #[test]
    fn cross_tenant_and_unknown_tenants_are_denied() {
        let config = TenantConfig {
            allowed: vec!["acme".into()],
            require_explicit: false,
        };
        let registry = TenantRegistry::new(&config);
        assert!(registry
            .resolve(&request(Some("other")), Some(&identity("acme")))
            .is_err());
        assert!(registry.resolve(&request(Some("other")), None).is_err());
    }

    #[test]
    fn explicit_tenant_can_be_required() {
        let config = TenantConfig {
            allowed: vec!["acme".into()],
            require_explicit: true,
        };
        let registry = TenantRegistry::new(&config);
        assert!(registry.resolve(&request(None), None).is_err());
        assert_eq!(
            registry.resolve(&request(Some("acme")), None).unwrap(),
            "acme"
        );
    }
}
