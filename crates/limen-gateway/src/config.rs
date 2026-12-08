//! Gateway configuration. Everything has a safe default so `limen serve`
//! works with no flags.

use limen_audit::Policy;
use limen_cache::ModelSpec;
use limen_core::identity::{DEFAULT_AUDIENCE, DEFAULT_MAX_DELEGATION_DEPTH};
use limen_core::{LimenError, Result};
use limen_mcp::ToolDescriptor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

use crate::admission::AdmissionConfig;
use crate::budget::AgentBudget;
use crate::tenant::TenantConfig;
use crate::upstream::UpstreamConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityConfig {
    #[serde(default)]
    pub require_identity: bool,
    #[serde(default = "default_identity_secret")]
    pub secret: String,
    #[serde(default = "default_identity_audience")]
    pub audience: String,
    #[serde(default = "default_max_delegation_depth")]
    pub max_delegation_depth: usize,
    /// Development-only card issuance endpoint.
    #[serde(default)]
    pub allow_dev_signing: bool,
}

fn default_identity_secret() -> String {
    "limen-development-secret".to_string()
}
fn default_identity_audience() -> String {
    DEFAULT_AUDIENCE.to_string()
}
fn default_max_delegation_depth() -> usize {
    DEFAULT_MAX_DELEGATION_DEPTH
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            require_identity: false,
            secret: default_identity_secret(),
            audience: default_identity_audience(),
            max_delegation_depth: default_max_delegation_depth(),
            allow_dev_signing: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    #[serde(default)]
    pub policy: Option<Policy>,
    #[serde(default)]
    pub models: Option<Vec<ModelSpec>>,
    #[serde(default = "default_cache_capacity")]
    pub cache_capacity_bytes: u64,
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl_ms: u128,
    #[serde(default = "default_bus_capacity")]
    pub bus_capacity: usize,
    #[serde(default)]
    pub journal_path: Option<String>,
    #[serde(default = "default_trace_capacity")]
    pub trace_capacity: usize,
    #[serde(default)]
    pub tools: Vec<ToolDescriptor>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default)]
    pub upstream: Option<UpstreamConfig>,
    #[serde(default)]
    pub budgets: BTreeMap<String, AgentBudget>,
    #[serde(default)]
    pub admission: AdmissionConfig,
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub tenants: TenantConfig,
}

fn default_cache_capacity() -> u64 {
    256 * 1024 * 1024
}
fn default_cache_ttl() -> u128 {
    300_000
}
fn default_bus_capacity() -> usize {
    64
}
fn default_trace_capacity() -> usize {
    20_000
}
fn default_top_k() -> usize {
    6
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            policy: None,
            models: None,
            cache_capacity_bytes: default_cache_capacity(),
            cache_ttl_ms: default_cache_ttl(),
            bus_capacity: default_bus_capacity(),
            journal_path: None,
            trace_capacity: default_trace_capacity(),
            tools: Vec::new(),
            top_k: default_top_k(),
            upstream: None,
            budgets: BTreeMap::new(),
            admission: AdmissionConfig::default(),
            identity: IdentityConfig::default(),
            tenants: TenantConfig::default(),
        }
    }
}

impl GatewayConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let config: GatewayConfig = serde_json::from_str(&text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.cache_capacity_bytes == 0 {
            return Err(LimenError::InvalidInput(
                "cache_capacity_bytes must be > 0".into(),
            ));
        }
        if self.bus_capacity == 0 {
            return Err(LimenError::InvalidInput("bus_capacity must be > 0".into()));
        }
        if self.top_k == 0 {
            return Err(LimenError::InvalidInput("top_k must be > 0".into()));
        }
        if let Some(models) = &self.models {
            if models.is_empty() {
                return Err(LimenError::InvalidInput("models must not be empty".into()));
            }
        }
        if let Some(upstream) = &self.upstream {
            upstream.validate()?;
        }
        if self.identity.secret.is_empty() || self.identity.audience.is_empty() {
            return Err(LimenError::InvalidInput(
                "identity secret and audience must not be empty".into(),
            ));
        }
        if self.identity.max_delegation_depth == 0 {
            return Err(LimenError::InvalidInput(
                "max_delegation_depth must be > 0".into(),
            ));
        }
        if self
            .tenants
            .allowed
            .iter()
            .any(|tenant| tenant.trim().is_empty())
        {
            return Err(LimenError::InvalidInput(
                "tenant ids must not be empty".into(),
            ));
        }
        Ok(())
    }

    pub fn policy(&self) -> Policy {
        self.policy.clone().unwrap_or_default()
    }

    pub fn models(&self) -> Vec<ModelSpec> {
        self.models.clone().unwrap_or_else(ModelSpec::demo_models)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        assert!(GatewayConfig::default().validate().is_ok());
    }

    #[test]
    fn example_config_deserializes() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/config.json");
        let config = GatewayConfig::from_file(path).unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.policy().invariants.len(), 2);
        assert_eq!(config.models().len(), 2);
        assert_eq!(config.tools.len(), 1);
    }

    #[test]
    fn rejects_zero_capacity() {
        let config = GatewayConfig {
            bus_capacity: 0,
            ..GatewayConfig::default()
        };
        assert!(config.validate().is_err());
    }
}
