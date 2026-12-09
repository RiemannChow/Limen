//! Shared vocabulary for the Limen control plane.
//!
//! Limen treats an LLM gateway as an execution boundary for agent traffic, not as
//! a smarter reverse proxy. The types in this crate are deliberately small: they
//! are the words the five modules use to agree on what a request, a decision and
//! a trace are.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod identity;

pub use identity::{AgentCard, Delegation, IdentityAuthority, UnsignedAgentCard, VerifiedIdentity};

/// JSON value alias used across module boundaries.
pub type Json = serde_json::Value;

/// Library result type.
pub type Result<T> = std::result::Result<T, LimenError>;

/// Wall clock in milliseconds since the Unix epoch.
pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Deterministic 64-bit FNV-1a. Used for cache prefix keys and stable ids so the
/// whole gateway stays reproducible in tests and simulation runs.
pub fn fnv1a64(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Stable hex representation of [`fnv1a64`].
pub fn short_hash(input: &str) -> String {
    format!("{:016x}", fnv1a64(input))
}

/// Deterministic pseudo random number generator (xorshift64*).
/// Avoids pulling a RNG dependency into every module and makes fuzzing reproducible.
#[derive(Debug, Clone)]
pub struct Xorshift {
    state: u64,
}

impl Xorshift {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }

    pub fn below(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() % upper as u64) as usize
    }
}

/// Risk classification shared by audit, MCP tools and bus messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RiskTier {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl RiskTier {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskTier::Low => "low",
            RiskTier::Medium => "medium",
            RiskTier::High => "high",
            RiskTier::Critical => "critical",
        }
    }
}

/// A single tool invocation proposed by an agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub tool: String,
    #[serde(default)]
    pub arguments: Json,
    #[serde(default)]
    pub purpose: Option<String>,
}

impl ToolCall {
    pub fn new(tool: impl Into<String>) -> Self {
        Self {
            tool: tool.into(),
            arguments: serde_json::Value::Null,
            purpose: None,
        }
    }
}

/// Everything the gateway needs to know about one agent turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRequest {
    pub agent_id: String,
    pub session_id: String,
    /// Natural language intent, used by the MCP semantic tool surface.
    #[serde(default)]
    pub intent: String,
    /// Tool calls the agent intends to make in this turn.
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    /// Stable prompt prefix; its hash is the KV cache lookup key.
    #[serde(default)]
    pub prompt_prefix: String,
    #[serde(default = "default_input_tokens")]
    pub input_tokens: u64,
    #[serde(default = "default_output_tokens")]
    pub expected_output_tokens: u64,
    /// Hard request budget in milliseconds. `0` disables the deadline.
    #[serde(default = "default_deadline")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Requested tenant namespace. Must match the verified identity tenant.
    #[serde(default)]
    pub tenant: Option<String>,
    /// Verified workload identity. When absent the gateway falls back to the
    /// trusted `agent_id` string unless identity is required by config.
    #[serde(default)]
    pub identity: Option<Delegation>,
}

fn default_input_tokens() -> u64 {
    2048
}
fn default_output_tokens() -> u64 {
    512
}
fn default_deadline() -> u64 {
    4000
}

impl AgentRequest {
    /// Cache key derived from the stable prompt prefix.
    pub fn prefix_hash(&self) -> u64 {
        fnv1a64(&self.prompt_prefix)
    }
}

/// The outcome of the model + KV cache joint decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    pub model_id: String,
    /// One of `reuse`, `migrate`, `compress`, `recompute`, `discard`.
    pub cache_action: String,
    pub cached_tokens: u64,
    pub estimated_input_cost_usd: f64,
    pub estimated_output_cost_usd: f64,
    pub estimated_ttft_ms: f64,
    /// Human readable proof of why this row of the decision table won.
    pub explanation: String,
}

/// The single response returned by the gateway pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayResponse {
    pub trace_id: String,
    pub task_id: String,
    /// `allow`, `escalate` or `deny`.
    pub decision: String,
    pub reason: String,
    /// Compact tool descriptors selected by the MCP semantic surface.
    pub active_tools: Vec<String>,
    pub route: Option<RouteDecision>,
    /// Audit details, including the reachable violating path when denied.
    pub audit: Json,
    /// Provider response when an upstream adapter is configured.
    #[serde(default)]
    pub upstream: Option<Json>,
}

/// Errors returned by every Limen module.
#[derive(Debug, thiserror::Error)]
pub enum LimenError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("denied by policy: {0}")]
    Denied(String),
    #[error("capacity exhausted: {0}")]
    Capacity(String),
    #[error("invalid state transition: {0}")]
    InvalidTransition(String),
    #[error("storage failure: {0}")]
    Storage(String),
    #[error("json failure: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io failure: {0}")]
    Io(#[from] std::io::Error),
}

/// Every pluggable module implements this marker so the gateway can report it.
pub trait LimenModule: Send + Sync {
    fn name(&self) -> &'static str;
    fn version(&self) -> &'static str {
        "0.1.0"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable() {
        assert_eq!(fnv1a64("limen"), fnv1a64("limen"));
        assert_ne!(fnv1a64("limen"), fnv1a64("Limen"));
        assert_eq!(short_hash("limen").len(), 16);
    }

    #[test]
    fn xorshift_is_reproducible_and_bounded() {
        let mut a = Xorshift::new(42);
        let mut b = Xorshift::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
            let f = a.next_f64();
            assert_eq!(f, b.next_f64());
            assert!((0.0..1.0).contains(&f));
            assert!(a.below(7) < 7);
            assert!(b.below(7) < 7);
        }
    }
}
