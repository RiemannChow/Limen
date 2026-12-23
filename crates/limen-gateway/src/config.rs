//! Gateway configuration. Everything has a safe default so `limen serve`
//! works with no flags.
//!
//! Production deployments override the file (or the defaults) through
//! environment variables — see [`GatewayConfig::apply_env_from`]. Secrets are
//! deliberately *not* required to live in the JSON file: `LIMEN_AUTH_TOKENS`
//! and `LIMEN_IDENTITY_SECRET` exist so credentials can come from the
//! orchestrator's secret store instead of a checked-in config.

use limen_audit::{Policy, ToolGraph};
use limen_cache::ModelSpec;
use limen_core::identity::{DEFAULT_AUDIENCE, DEFAULT_MAX_DELEGATION_DEPTH};
use limen_core::{LimenError, Result};
use limen_mcp::ToolDescriptor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

use crate::admission::AdmissionConfig;
use crate::budget::AgentBudget;
use crate::security::DEFAULT_PUBLIC_PATHS;
use crate::state::StateConfig;
use crate::tenant::TenantConfig;
use crate::upstream::UpstreamConfig;

/// The well-known secret shipped in the source tree. Accepted for local demos
/// only: `validate` refuses to start with it once identity is enforced.
pub const DEFAULT_DEV_SECRET: &str = "limen-development-secret";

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
    DEFAULT_DEV_SECRET.to_string()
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

/// A token bound to a real principal and a set of narrow scopes.
///
/// Tokens are never logged. `previous_tokens` supports rotation: both the old
/// and new credential remain valid until the old one is removed from config,
/// while all audit records resolve to the same principal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrincipalCredential {
    /// Stable principal id, e.g. `agent:seek-react-agent` or `human:alice`.
    pub principal: String,
    /// Currently active bearer token.
    pub token: String,
    /// Retired-but-accepted tokens during a rotation window.
    #[serde(default)]
    pub previous_tokens: Vec<String>,
    /// Fine-grained permissions: `tool:<name>`, `route:<path>`, `model:<id>`.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// `operator` credentials may sign agent cards; `agent` credentials may not.
    #[serde(default = "default_agent_role")]
    pub role: String,
}

fn default_agent_role() -> String {
    "agent".to_string()
}

/// Inbound authentication and admission control.
///
/// `require_auth` defaults to `false` so the local demo keeps working, but
/// `validate` refuses to start when it is on with no credential configured.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Require a bearer credential on every non-public route.
    #[serde(default)]
    pub require_auth: bool,
    /// Accepted bearer credentials. Compare in constant time; never logged.
    #[serde(default)]
    pub tokens: Vec<String>,
    /// Named credentials with principal identity and scoped permissions.
    #[serde(default)]
    pub principals: Vec<PrincipalCredential>,
    /// Routes reachable without a credential.
    #[serde(default = "default_public_paths")]
    pub public_paths: Vec<String>,
    /// Largest accepted request body, in bytes.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum number of requests in flight at once.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// Process-wide request budget per second. `0` disables the limiter.
    #[serde(default)]
    pub rate_limit_rps: u32,
    /// Bucket depth for bursts; clamped up to `rate_limit_rps`.
    #[serde(default)]
    pub rate_limit_burst: u32,
}

fn default_public_paths() -> Vec<String> {
    DEFAULT_PUBLIC_PATHS
        .iter()
        .map(|path| path.to_string())
        .collect()
}
fn default_max_body_bytes() -> usize {
    2 * 1024 * 1024
}
fn default_max_concurrency() -> usize {
    512
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            require_auth: false,
            tokens: Vec::new(),
            principals: Vec::new(),
            public_paths: default_public_paths(),
            max_body_bytes: default_max_body_bytes(),
            max_concurrency: default_max_concurrency(),
            rate_limit_rps: 0,
            rate_limit_burst: 0,
        }
    }
}

/// In-process TLS termination. Absent means plaintext HTTP, which is fine on a
/// loopback demo and wrong behind a public listener.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    /// PEM certificate chain, leaf first.
    pub cert_path: String,
    /// PEM private key matching the leaf certificate.
    pub key_path: String,
}

/// Compliance controls for the audit trail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    /// Rotate the JSONL file once it exceeds this many bytes. `0` disables
    /// size-based rotation.
    #[serde(default = "default_audit_max_bytes")]
    pub max_bytes: u64,
    /// Number of rotated files to keep. Oldest files are pruned first.
    #[serde(default = "default_audit_max_files")]
    pub max_files: usize,
    /// Delete rotated files older than this many days. `0` disables age-based
    /// retention.
    #[serde(default)]
    pub retention_days: u64,
    /// Optional append-only HTTP sink. Each JSONL line is POSTed here too.
    #[serde(default)]
    pub sink_url: Option<String>,
    /// Bearer token for the sink. Usually supplied via `LIMEN_AUDIT_SINK_TOKEN`.
    #[serde(default)]
    pub sink_token: Option<String>,
    #[serde(default = "default_audit_sink_timeout_ms")]
    pub sink_timeout_ms: u64,
    /// HMAC key used to sign each chain hash. Set via `LIMEN_AUDIT_SIGNING_KEY`.
    #[serde(default)]
    pub signing_key: Option<String>,
    /// Optional external hash anchor. The chain tip is POSTed every N entries.
    #[serde(default)]
    pub anchor_url: Option<String>,
    #[serde(default = "default_anchor_every")]
    pub anchor_every: u64,
    /// Log every read of the audit API as a `audit.read` change entry.
    #[serde(default = "default_true")]
    pub log_reads: bool,
}

fn default_audit_max_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_audit_max_files() -> usize {
    10
}
fn default_audit_sink_timeout_ms() -> u64 {
    2_000
}
fn default_anchor_every() -> u64 {
    100
}
fn default_true() -> bool {
    true
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_bytes: default_audit_max_bytes(),
            max_files: default_audit_max_files(),
            retention_days: 0,
            sink_url: None,
            sink_token: None,
            sink_timeout_ms: default_audit_sink_timeout_ms(),
            signing_key: None,
            anchor_url: None,
            anchor_every: default_anchor_every(),
            log_reads: true,
        }
    }
}

/// Deployment-time regression gate for the audited policy.
///
/// A production config can point at a golden dataset and its promoted
/// baseline. The gateway evaluates the configured policy against that
/// baseline at startup and refuses to serve when promotion is not allowed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenGateConfig {
    /// JSON-encoded golden dataset (see `crates/limen-gateway/src/golden.rs`).
    pub dataset_path: String,
    /// JSON-encoded promoted baseline for that dataset.
    pub baseline_path: String,
    /// Minimum pass rate required before the gateway serves traffic.
    #[serde(default = "default_golden_min_pass_rate")]
    pub min_pass_rate: f64,
}

fn default_golden_min_pass_rate() -> f64 {
    1.0
}

impl Default for GoldenGateConfig {
    fn default() -> Self {
        Self {
            dataset_path: String::new(),
            baseline_path: String::new(),
            min_pass_rate: default_golden_min_pass_rate(),
        }
    }
}

/// Shutdown timing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfig {
    /// Milliseconds between flipping `/readyz` to "draining" and closing the
    /// listener. This is the window a load balancer gets to notice the instance
    /// is leaving, so it should be at least one probe interval.
    #[serde(default = "default_drain_grace_ms")]
    pub drain_grace_ms: u64,
}

fn default_drain_grace_ms() -> u64 {
    2_000
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            drain_grace_ms: default_drain_grace_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    #[serde(default)]
    pub policy: Option<Policy>,
    /// Enabled-tool graph used by the audit engine. Unset keeps the demo graph
    /// for local development; production configs must list their real tools.
    #[serde(default)]
    pub tool_graph: Option<ToolGraph>,
    /// Optional startup regression gate for the configured policy.
    #[serde(default)]
    pub golden_gate: Option<GoldenGateConfig>,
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
    /// Append-only JSONL audit trail. Unset keeps the trail in memory only.
    #[serde(default)]
    pub audit_log_path: Option<String>,
    /// Depth of the in-memory audit ring backing `/v1/audit/trail`.
    #[serde(default = "default_audit_log_capacity")]
    pub audit_log_capacity: usize,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default = "default_trace_capacity")]
    pub trace_capacity: usize,
    #[serde(default)]
    pub tools: Vec<ToolDescriptor>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default)]
    pub upstream: Option<UpstreamConfig>,
    #[serde(default)]
    pub providers: Vec<crate::providers::Provider>,
    #[serde(default)]
    pub budgets: BTreeMap<String, AgentBudget>,
    /// Alert when provider-reported cost differs from the routing estimate by
    /// more than this percentage.
    #[serde(default = "default_cost_alert_pct")]
    pub cost_alert_pct: f64,
    /// Ignore divergences below this absolute USD amount.
    #[serde(default = "default_cost_alert_min_usd")]
    pub cost_alert_min_usd: f64,
    #[serde(default)]
    pub admission: AdmissionConfig,
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub tenants: TenantConfig,
    /// Replication and shared-state settings.
    #[serde(default)]
    pub state: StateConfig,
    /// File this config was loaded from, if any. Not part of the schema: it is
    /// runtime provenance, used by `/v1/config/effective` and credential
    /// reload, so a config cannot smuggle in a different source path.
    #[serde(skip)]
    pub source_path: Option<String>,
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
fn default_cost_alert_pct() -> f64 {
    25.0
}
fn default_cost_alert_min_usd() -> f64 {
    0.000_001
}
fn default_audit_log_capacity() -> usize {
    crate::auditlog::DEFAULT_CAPACITY
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            policy: None,
            tool_graph: None,
            golden_gate: None,
            models: None,
            cache_capacity_bytes: default_cache_capacity(),
            cache_ttl_ms: default_cache_ttl(),
            bus_capacity: default_bus_capacity(),
            journal_path: None,
            audit_log_path: None,
            audit_log_capacity: default_audit_log_capacity(),
            audit: AuditConfig::default(),
            trace_capacity: default_trace_capacity(),
            tools: Vec::new(),
            top_k: default_top_k(),
            upstream: None,
            providers: Vec::new(),
            budgets: BTreeMap::new(),
            cost_alert_pct: default_cost_alert_pct(),
            cost_alert_min_usd: default_cost_alert_min_usd(),
            admission: AdmissionConfig::default(),
            identity: IdentityConfig::default(),
            security: SecurityConfig::default(),
            tls: None,
            runtime: RuntimeConfig::default(),
            tenants: TenantConfig::default(),
            state: StateConfig::default(),
            source_path: None,
        }
    }
}

impl GatewayConfig {
    /// Parse a config file without validating it. Production files keep
    /// secrets out of source control and expect `LIMEN_*` overrides to supply
    /// them, so validation must run after those overrides are applied.
    pub fn from_file_unvalidated(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Resolve the effective configuration: file (or defaults) first, then
    /// environment overrides, then validation. This is the entry point used by
    /// `limen serve` and `limen doctor`.
    pub fn load(path: Option<&str>) -> Result<Self> {
        let mut config = match path {
            Some(path) => Self::from_file_unvalidated(path)?,
            None => Self::default(),
        };
        config.source_path = path.map(|path| path.to_string());
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Apply `LIMEN_*` environment overrides from the process environment.
    pub fn apply_env(&mut self) -> Result<()> {
        self.apply_env_from(|key| std::env::var(key).ok())
    }

    /// Apply overrides from an arbitrary lookup. Split out from [`Self::apply_env`]
    /// so the mapping is testable without mutating process-wide state.
    ///
    /// Recognised variables:
    ///
    /// | Variable | Field |
    /// | --- | --- |
    /// | `LIMEN_REQUIRE_AUTH` | `security.require_auth` |
    /// | `LIMEN_AUTH_TOKENS` | `security.tokens` (comma separated) |
    /// | `LIMEN_PRINCIPALS` | `security.principals` (JSON array) |
    /// | `LIMEN_MAX_BODY_BYTES` | `security.max_body_bytes` |
    /// | `LIMEN_MAX_CONCURRENCY` | `security.max_concurrency` |
    /// | `LIMEN_RATE_LIMIT_RPS` | `security.rate_limit_rps` |
    /// | `LIMEN_RATE_LIMIT_BURST` | `security.rate_limit_burst` |
    /// | `LIMEN_IDENTITY_SECRET` | `identity.secret` |
    /// | `LIMEN_IDENTITY_AUDIENCE` | `identity.audience` |
    /// | `LIMEN_REQUIRE_IDENTITY` | `identity.require_identity` |
    /// | `LIMEN_ALLOW_DEV_SIGNING` | `identity.allow_dev_signing` |
    /// | `LIMEN_TRACE_CAPACITY` | `trace_capacity` |
    /// | `LIMEN_BUS_CAPACITY` | `bus_capacity` |
    /// | `LIMEN_TOP_K` | `top_k` |
    /// | `LIMEN_COST_ALERT_PCT` | `cost_alert_pct` |
    /// | `LIMEN_COST_ALERT_MIN_USD` | `cost_alert_min_usd` |
    /// | `LIMEN_JOURNAL_PATH` | `journal_path` |
    /// | `LIMEN_AUDIT_LOG_PATH` | `audit_log_path` |
    /// | `LIMEN_AUDIT_LOG_CAPACITY` | `audit_log_capacity` |
    /// | `LIMEN_AUDIT_MAX_BYTES` | `audit.max_bytes` |
    /// | `LIMEN_AUDIT_MAX_FILES` | `audit.max_files` |
    /// | `LIMEN_AUDIT_RETENTION_DAYS` | `audit.retention_days` |
    /// | `LIMEN_AUDIT_SINK_URL` | `audit.sink_url` |
    /// | `LIMEN_AUDIT_SINK_TOKEN` | `audit.sink_token` |
    /// | `LIMEN_AUDIT_SINK_TIMEOUT_MS` | `audit.sink_timeout_ms` |
    /// | `LIMEN_AUDIT_SIGNING_KEY` | `audit.signing_key` |
    /// | `LIMEN_AUDIT_ANCHOR_URL` | `audit.anchor_url` |
    /// | `LIMEN_AUDIT_ANCHOR_EVERY` | `audit.anchor_every` |
    /// | `LIMEN_AUDIT_LOG_READS` | `audit.log_reads` |
    /// | `LIMEN_TLS_CERT` | `tls.cert_path` |
    /// | `LIMEN_TLS_KEY` | `tls.key_path` |
    /// | `LIMEN_DRAIN_GRACE_MS` | `runtime.drain_grace_ms` |
    /// | `LIMEN_REPLICAS` | `state.replicas` |
    /// | `LIMEN_SHARED_STATE_PATH` | `state.shared_path` |
    /// | `LIMEN_STATE_IDEMPOTENCY_TTL_MS` | `state.idempotency_ttl_ms` |
    /// | `LIMEN_STATE_MAX_IDEMPOTENCY_KEYS` | `state.max_idempotency_keys` |
    pub fn apply_env_from<F>(&mut self, lookup: F) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |key: &str| lookup(key).map(|value| value.trim().to_string());

        if let Some(value) = get("LIMEN_REQUIRE_AUTH") {
            self.security.require_auth = parse_bool("LIMEN_REQUIRE_AUTH", &value)?;
        }
        if let Some(value) = get("LIMEN_AUTH_TOKENS") {
            self.security.tokens = value
                .split(',')
                .map(|token| token.trim().to_string())
                .filter(|token| !token.is_empty())
                .collect();
        }
        if let Some(value) = get("LIMEN_PRINCIPALS") {
            self.security.principals = serde_json::from_str(&value).map_err(|error| {
                LimenError::InvalidInput(format!("LIMEN_PRINCIPALS is not valid JSON: {error}"))
            })?;
        }
        if let Some(value) = get("LIMEN_MAX_BODY_BYTES") {
            self.security.max_body_bytes = parse_usize("LIMEN_MAX_BODY_BYTES", &value)?;
        }
        if let Some(value) = get("LIMEN_MAX_CONCURRENCY") {
            self.security.max_concurrency = parse_usize("LIMEN_MAX_CONCURRENCY", &value)?;
        }
        if let Some(value) = get("LIMEN_RATE_LIMIT_RPS") {
            self.security.rate_limit_rps = parse_u32("LIMEN_RATE_LIMIT_RPS", &value)?;
        }
        if let Some(value) = get("LIMEN_RATE_LIMIT_BURST") {
            self.security.rate_limit_burst = parse_u32("LIMEN_RATE_LIMIT_BURST", &value)?;
        }
        if let Some(value) = get("LIMEN_IDENTITY_SECRET") {
            self.identity.secret = value;
        }
        if let Some(value) = get("LIMEN_IDENTITY_AUDIENCE") {
            self.identity.audience = value;
        }
        if let Some(value) = get("LIMEN_REQUIRE_IDENTITY") {
            self.identity.require_identity = parse_bool("LIMEN_REQUIRE_IDENTITY", &value)?;
        }
        if let Some(value) = get("LIMEN_ALLOW_DEV_SIGNING") {
            self.identity.allow_dev_signing = parse_bool("LIMEN_ALLOW_DEV_SIGNING", &value)?;
        }
        if let Some(value) = get("LIMEN_TRACE_CAPACITY") {
            self.trace_capacity = parse_usize("LIMEN_TRACE_CAPACITY", &value)?;
        }
        if let Some(value) = get("LIMEN_BUS_CAPACITY") {
            self.bus_capacity = parse_usize("LIMEN_BUS_CAPACITY", &value)?;
        }
        if let Some(value) = get("LIMEN_TOP_K") {
            self.top_k = parse_usize("LIMEN_TOP_K", &value)?;
        }
        if let Some(value) = get("LIMEN_COST_ALERT_PCT") {
            self.cost_alert_pct = parse_f64("LIMEN_COST_ALERT_PCT", &value)?;
        }
        if let Some(value) = get("LIMEN_COST_ALERT_MIN_USD") {
            self.cost_alert_min_usd = parse_f64("LIMEN_COST_ALERT_MIN_USD", &value)?;
        }
        if let Some(value) = get("LIMEN_JOURNAL_PATH") {
            self.journal_path = if value.is_empty() { None } else { Some(value) };
        }
        if let Some(value) = get("LIMEN_AUDIT_LOG_PATH") {
            self.audit_log_path = if value.is_empty() { None } else { Some(value) };
        }
        if let Some(value) = get("LIMEN_AUDIT_LOG_CAPACITY") {
            self.audit_log_capacity = parse_usize("LIMEN_AUDIT_LOG_CAPACITY", &value)?;
        }
        if let Some(value) = get("LIMEN_AUDIT_MAX_BYTES") {
            self.audit.max_bytes = parse_u64("LIMEN_AUDIT_MAX_BYTES", &value)?;
        }
        if let Some(value) = get("LIMEN_AUDIT_MAX_FILES") {
            self.audit.max_files = parse_usize("LIMEN_AUDIT_MAX_FILES", &value)?;
        }
        if let Some(value) = get("LIMEN_AUDIT_RETENTION_DAYS") {
            self.audit.retention_days = parse_u64("LIMEN_AUDIT_RETENTION_DAYS", &value)?;
        }
        if let Some(value) = get("LIMEN_AUDIT_SINK_URL") {
            self.audit.sink_url = if value.is_empty() { None } else { Some(value) };
        }
        if let Some(value) = get("LIMEN_AUDIT_SINK_TOKEN") {
            self.audit.sink_token = if value.is_empty() { None } else { Some(value) };
        }
        if let Some(value) = get("LIMEN_AUDIT_SINK_TIMEOUT_MS") {
            self.audit.sink_timeout_ms = parse_u64("LIMEN_AUDIT_SINK_TIMEOUT_MS", &value)?;
        }
        if let Some(value) = get("LIMEN_AUDIT_SIGNING_KEY") {
            self.audit.signing_key = if value.is_empty() { None } else { Some(value) };
        }
        if let Some(value) = get("LIMEN_AUDIT_ANCHOR_URL") {
            self.audit.anchor_url = if value.is_empty() { None } else { Some(value) };
        }
        if let Some(value) = get("LIMEN_AUDIT_ANCHOR_EVERY") {
            self.audit.anchor_every = parse_u64("LIMEN_AUDIT_ANCHOR_EVERY", &value)?;
        }
        if let Some(value) = get("LIMEN_AUDIT_LOG_READS") {
            self.audit.log_reads = parse_bool("LIMEN_AUDIT_LOG_READS", &value)?;
        }
        if let Some(value) = get("LIMEN_DRAIN_GRACE_MS") {
            self.runtime.drain_grace_ms = parse_u64("LIMEN_DRAIN_GRACE_MS", &value)?;
        }
        if let Some(value) = get("LIMEN_REPLICAS") {
            self.state.replicas = parse_usize("LIMEN_REPLICAS", &value)?;
        }
        if let Some(value) = get("LIMEN_SHARED_STATE_PATH") {
            self.state.shared_path = if value.is_empty() { None } else { Some(value) };
        }
        if let Some(value) = get("LIMEN_STATE_IDEMPOTENCY_TTL_MS") {
            self.state.idempotency_ttl_ms = parse_u64("LIMEN_STATE_IDEMPOTENCY_TTL_MS", &value)?;
        }
        if let Some(value) = get("LIMEN_STATE_MAX_IDEMPOTENCY_KEYS") {
            self.state.max_idempotency_keys =
                parse_usize("LIMEN_STATE_MAX_IDEMPOTENCY_KEYS", &value)?;
        }
        // TLS needs both halves; a lone path is a configuration error, not a
        // silent fallback to plaintext.
        match (get("LIMEN_TLS_CERT"), get("LIMEN_TLS_KEY")) {
            (Some(cert), Some(key)) => {
                self.tls = if cert.is_empty() && key.is_empty() {
                    None
                } else {
                    Some(TlsConfig {
                        cert_path: cert,
                        key_path: key,
                    })
                };
            }
            (Some(cert), None) if !cert.is_empty() => {
                return Err(LimenError::InvalidInput(
                    "LIMEN_TLS_CERT is set but LIMEN_TLS_KEY is missing".into(),
                ));
            }
            (None, Some(key)) if !key.is_empty() => {
                return Err(LimenError::InvalidInput(
                    "LIMEN_TLS_KEY is set but LIMEN_TLS_CERT is missing".into(),
                ));
            }
            _ => {}
        }
        Ok(())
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
        if self.state.replicas == 0 {
            return Err(LimenError::InvalidInput(
                "state.replicas must be > 0".into(),
            ));
        }
        if self.state.replicas > 1 && self.state.shared_path.is_none() {
            return Err(LimenError::InvalidInput(
                "state.replicas > 1 requires state.shared_path on a shared filesystem".into(),
            ));
        }
        if self.state.replicas > 1 && self.audit_log_path.is_none() {
            return Err(LimenError::InvalidInput(
                "state.replicas > 1 requires audit_log_path on shared storage".into(),
            ));
        }
        if self.audit_log_capacity == 0 {
            return Err(LimenError::InvalidInput(
                "audit_log_capacity must be > 0".into(),
            ));
        }
        if let Some(policy) = &self.policy {
            if policy.version.trim().is_empty() {
                return Err(LimenError::InvalidInput(
                    "policy.version must not be empty".into(),
                ));
            }
            if policy.invariants.is_empty() {
                return Err(LimenError::InvalidInput(
                    "a configured policy must declare at least one invariant".into(),
                ));
            }
        }
        if let Some(graph) = &self.tool_graph {
            if graph.tools.is_empty() {
                return Err(LimenError::InvalidInput(
                    "tool_graph must not be empty when configured".into(),
                ));
            }
            if graph.tools.keys().any(|name| name.trim().is_empty()) {
                return Err(LimenError::InvalidInput(
                    "tool names must not be empty".into(),
                ));
            }
            for edge in &graph.edges {
                if !graph.tools.contains_key(&edge.from) || !graph.tools.contains_key(&edge.to) {
                    return Err(LimenError::InvalidInput(format!(
                        "tool graph edge {} -> {} references an unknown tool",
                        edge.from, edge.to
                    )));
                }
            }
            if let Some(policy) = &self.policy {
                let referenced = policy
                    .denied_tools
                    .iter()
                    .chain(policy.approval_tools.iter())
                    .chain(
                        policy
                            .hidden_states
                            .iter()
                            .flat_map(|state| state.sources.iter()),
                    )
                    .chain(policy.observations.iter().map(|model| &model.tool));
                for tool in referenced {
                    if !graph.contains(tool) {
                        return Err(LimenError::InvalidInput(format!(
                            "policy references tool `{tool}` which is not in tool_graph"
                        )));
                    }
                }
            }
        }
        if !self.cost_alert_pct.is_finite() || self.cost_alert_pct < 0.0 {
            return Err(LimenError::InvalidInput(
                "cost_alert_pct must be a finite non-negative number".into(),
            ));
        }
        if !self.cost_alert_min_usd.is_finite() || self.cost_alert_min_usd < 0.0 {
            return Err(LimenError::InvalidInput(
                "cost_alert_min_usd must be a finite non-negative number".into(),
            ));
        }
        if self.audit.max_files == 0 {
            return Err(LimenError::InvalidInput(
                "audit.max_files must be > 0".into(),
            ));
        }
        if self.audit.sink_timeout_ms == 0 {
            return Err(LimenError::InvalidInput(
                "audit.sink_timeout_ms must be > 0".into(),
            ));
        }
        if self.audit.anchor_every == 0 {
            return Err(LimenError::InvalidInput(
                "audit.anchor_every must be > 0".into(),
            ));
        }
        if let Some(gate) = &self.golden_gate {
            if gate.dataset_path.trim().is_empty() || gate.baseline_path.trim().is_empty() {
                return Err(LimenError::InvalidInput(
                    "golden_gate.dataset_path and baseline_path must both be set".into(),
                ));
            }
            if !(0.0..=1.0).contains(&gate.min_pass_rate) {
                return Err(LimenError::InvalidInput(
                    "golden_gate.min_pass_rate must be between 0 and 1".into(),
                ));
            }
        }
        if let Some(models) = &self.models {
            if models.is_empty() {
                return Err(LimenError::InvalidInput("models must not be empty".into()));
            }
        }
        crate::providers::validate(&self.providers)?;
        if let Some(upstream) = &self.upstream {
            if !self.providers.is_empty() {
                return Err(LimenError::InvalidInput(
                    "choose either providers or upstream".into(),
                ));
            }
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
        // Development card issuance must never be reachable on a protected
        // gateway: it would let any authenticated agent mint its own identity.
        if self.identity.allow_dev_signing
            && (self.security.require_auth || self.identity.require_identity)
        {
            return Err(LimenError::InvalidInput(
                "identity.allow_dev_signing cannot be enabled on a protected gateway".into(),
            ));
        }
        // Fail closed: the shipped development secret is public knowledge, so
        // enabling identity verification with it would let anyone mint cards.
        if self.identity.require_identity && self.identity.secret == DEFAULT_DEV_SECRET {
            return Err(LimenError::InvalidInput(
                "identity.require_identity is on but identity.secret is the built-in \
                 development secret; set LIMEN_IDENTITY_SECRET or identity.secret"
                    .into(),
            ));
        }
        // Fail closed: requiring auth with no credential configured would lock
        // every caller out, and silently allowing them in is worse.
        if self.security.require_auth
            && self.security.tokens.is_empty()
            && self.security.principals.is_empty()
        {
            return Err(LimenError::InvalidInput(
                "security.require_auth is on but no tokens or principals are configured; set \
                 LIMEN_AUTH_TOKENS/security.tokens or security.principals"
                    .into(),
            ));
        }
        if self
            .security
            .tokens
            .iter()
            .any(|token| token.trim().is_empty())
        {
            return Err(LimenError::InvalidInput(
                "security tokens must not be empty".into(),
            ));
        }
        let mut seen_tokens = std::collections::BTreeSet::new();
        for credential in &self.security.principals {
            if credential.principal.trim().is_empty()
                || credential.token.trim().is_empty()
                || credential.role.trim().is_empty()
            {
                return Err(LimenError::InvalidInput(
                    "principal, token and role must not be empty".into(),
                ));
            }
            if !matches!(credential.role.as_str(), "agent" | "operator") {
                return Err(LimenError::InvalidInput(format!(
                    "unknown role `{}` for principal `{}`",
                    credential.role, credential.principal
                )));
            }
            for token in std::iter::once(&credential.token).chain(credential.previous_tokens.iter())
            {
                if token.trim().is_empty() {
                    return Err(LimenError::InvalidInput(format!(
                        "empty token for principal `{}`",
                        credential.principal
                    )));
                }
                if !seen_tokens.insert(token.as_str()) {
                    return Err(LimenError::InvalidInput(
                        "a bearer token is configured more than once".into(),
                    ));
                }
            }
        }
        if self.security.max_body_bytes == 0 {
            return Err(LimenError::InvalidInput(
                "security.max_body_bytes must be > 0".into(),
            ));
        }
        if self.security.max_concurrency == 0 {
            return Err(LimenError::InvalidInput(
                "security.max_concurrency must be > 0".into(),
            ));
        }
        if self.security.rate_limit_rps > 0 && self.security.rate_limit_burst == 0 {
            return Err(LimenError::InvalidInput(
                "security.rate_limit_burst must be > 0 when rate_limit_rps is set".into(),
            ));
        }
        if let Some(tls) = &self.tls {
            if tls.cert_path.trim().is_empty() || tls.key_path.trim().is_empty() {
                return Err(LimenError::InvalidInput(
                    "tls.cert_path and tls.key_path must both be set".into(),
                ));
            }
        }
        // A typo here would otherwise stall every deploy for hours.
        if self.runtime.drain_grace_ms > 300_000 {
            return Err(LimenError::InvalidInput(
                "runtime.drain_grace_ms must be <= 300000 (5 minutes)".into(),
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

    pub fn tool_graph(&self) -> ToolGraph {
        self.tool_graph.clone().unwrap_or_else(ToolGraph::demo)
    }

    pub fn models(&self) -> Vec<ModelSpec> {
        self.models.clone().unwrap_or_else(ModelSpec::demo_models)
    }

    /// Effective configuration with every secret replaced by a presence marker.
    ///
    /// This is what `/v1/config/effective` returns. Operators need to confirm
    /// which values actually took effect after a file edit plus env overrides;
    /// they must never be handed the credentials themselves, so tokens become
    /// counts, keys become `{"set": true}`, and principals keep their identity
    /// and scopes but not their token material.
    pub fn redacted(&self) -> serde_json::Value {
        use serde_json::json;

        let presence = |value: &Option<String>| match value {
            Some(text) if !text.trim().is_empty() => json!({"set": true}),
            _ => json!({"set": false}),
        };

        let principals: Vec<serde_json::Value> = self
            .security
            .principals
            .iter()
            .map(|credential| {
                json!({
                    "principal": credential.principal,
                    "role": credential.role,
                    "scopes": credential.scopes,
                    "tokens": 1 + credential.previous_tokens.len(),
                })
            })
            .collect();

        let audit = json!({
            "path": self.audit_log_path,
            "capacity": self.audit_log_capacity,
            "max_bytes": self.audit.max_bytes,
            "max_files": self.audit.max_files,
            "retention_days": self.audit.retention_days,
            "sink_url": self.audit.sink_url,
            "sink_token": presence(&self.audit.sink_token),
            "sink_timeout_ms": self.audit.sink_timeout_ms,
            "signing_key": presence(&self.audit.signing_key),
            "anchor_url": self.audit.anchor_url,
            "anchor_every": self.audit.anchor_every,
            "log_reads": self.audit.log_reads,
        });

        json!({
            "source_path": self.source_path,
            "policy_version": self.policy().version,
            "policy_digest": self.policy().digest(),
            "graph_digest": self.tool_graph().digest(),
            "golden_gate": self.golden_gate.is_some(),
            "security": {
                "require_auth": self.security.require_auth,
                "public_paths": self.security.public_paths,
                "max_body_bytes": self.security.max_body_bytes,
                "max_concurrency": self.security.max_concurrency,
                "rate_limit_rps": self.security.rate_limit_rps,
                "rate_limit_burst": self.security.rate_limit_burst,
                "tokens": {"count": self.security.tokens.len()},
                "principals": principals,
            },
            "identity": {
                "require_identity": self.identity.require_identity,
                "audience": self.identity.audience,
                "secret": presence(&Some(self.identity.secret.clone())),
                "max_delegation_depth": self.identity.max_delegation_depth,
                "allow_dev_signing": self.identity.allow_dev_signing,
            },
            "upstream": self.upstream.as_ref().map(|upstream| json!({
                "endpoint": upstream.endpoint,
                "api_key": presence(&upstream.api_key),
                "timeout_ms": upstream.timeout_ms,
                "max_retries": upstream.max_retries,
            })),
            "providers": self.providers.iter().map(|p| json!({"name":p.name,"enabled":p.enabled,"models":p.models})).collect::<Vec<_>>(),
        "audit": audit,
            "state": {
                "replicas": self.state.replicas,
                "backend": if self.state.shared_path.is_some() { "shared-file" } else { "memory" },
                "path": self.state.shared_path,
                "lock_timeout_ms": self.state.lock_timeout_ms,
            },
            "tls": self.tls.as_ref().map(|tls| json!({
                "enabled": true,
                "cert_path": tls.cert_path,
                "key_path": "<redacted>",
            })),
            "models": self.models().iter().map(|model| model.id.clone()).collect::<Vec<_>>(),
            "tools": self.tools.iter().map(|tool| tool.name.clone()).collect::<Vec<_>>(),
            "budgets": self.budgets.keys().collect::<Vec<_>>(),
            "trace_capacity": self.trace_capacity,
            "cache_capacity_bytes": self.cache_capacity_bytes,
            "top_k": self.top_k,
        })
    }
}

fn parse_bool(key: &str, value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(LimenError::InvalidInput(format!(
            "{key} must be a boolean, got {other:?}"
        ))),
    }
}

fn parse_usize(key: &str, value: &str) -> Result<usize> {
    value.trim().parse::<usize>().map_err(|_| {
        LimenError::InvalidInput(format!(
            "{key} must be a non-negative integer, got {value:?}"
        ))
    })
}

fn parse_u64(key: &str, value: &str) -> Result<u64> {
    value.trim().parse::<u64>().map_err(|_| {
        LimenError::InvalidInput(format!(
            "{key} must be a non-negative integer, got {value:?}"
        ))
    })
}

fn parse_f64(key: &str, value: &str) -> Result<f64> {
    let parsed = value
        .trim()
        .parse::<f64>()
        .map_err(|_| LimenError::InvalidInput(format!("{key} must be a number, got {value:?}")))?;
    if !parsed.is_finite() || parsed < 0.0 {
        return Err(LimenError::InvalidInput(format!(
            "{key} must be a finite non-negative number, got {value:?}"
        )));
    }
    Ok(parsed)
}

fn parse_u32(key: &str, value: &str) -> Result<u32> {
    value.trim().parse::<u32>().map_err(|_| {
        LimenError::InvalidInput(format!(
            "{key} must be a non-negative integer, got {value:?}"
        ))
    })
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
        let config = GatewayConfig::from_file_unvalidated(path).unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.policy().invariants.len(), 2);
        assert_eq!(config.models().len(), 2);
        assert_eq!(config.tools.len(), 1);
    }

    #[test]
    fn production_example_uses_a_real_tool_graph_and_golden_gate() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/config.production.json"
        );
        let config = GatewayConfig::from_file_unvalidated(path).unwrap();
        let graph = config.tool_graph();
        assert!(graph.contains("seek_sql_query"));
        assert!(graph.contains("seek_hybrid_search"));
        assert!(graph.contains("delete_records"));
        assert_eq!(config.policy().version, "prod-v1");
        let gate = config.golden_gate.as_ref().unwrap();
        assert!(gate.min_pass_rate > 0.0);
        // Auth secrets and TLS material come from the runtime environment.
        let mut with_secrets = config.clone();
        with_secrets.security.tokens = vec!["from-secret-store".into()];
        with_secrets.validate().unwrap();
    }

    #[test]
    fn policy_cannot_reference_a_tool_outside_the_graph() {
        let mut config = GatewayConfig::default();
        let mut policy = Policy::demo();
        policy.denied_tools.push("ghost_tool".into());
        config.policy = Some(policy);
        config.tool_graph = Some(ToolGraph::demo());
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("ghost_tool"), "{error}");
    }

    #[test]
    fn duplicate_or_unknown_principal_tokens_fail_closed() {
        let mut config = GatewayConfig {
            security: SecurityConfig {
                principals: vec![PrincipalCredential {
                    principal: "agent:a".into(),
                    token: "dup".into(),
                    previous_tokens: vec!["dup".into()],
                    scopes: vec![],
                    role: "agent".into(),
                }],
                ..SecurityConfig::default()
            },
            ..GatewayConfig::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("more than once"), "{error}");

        config.security.principals[0].previous_tokens.clear();
        config.security.principals[0].role = "admin".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("unknown role"), "{error}");
    }

    #[test]
    fn dev_signing_cannot_be_enabled_on_a_protected_gateway() {
        let mut config = GatewayConfig {
            security: SecurityConfig {
                require_auth: true,
                tokens: vec!["token".into()],
                ..SecurityConfig::default()
            },
            ..GatewayConfig::default()
        };
        config.identity.allow_dev_signing = true;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("allow_dev_signing"), "{error}");
    }

    #[test]
    fn principals_can_supply_authentication_without_legacy_tokens() {
        let config = GatewayConfig {
            security: SecurityConfig {
                require_auth: true,
                principals: vec![PrincipalCredential {
                    principal: "human:alice".into(),
                    token: "t".into(),
                    previous_tokens: Vec::new(),
                    scopes: vec!["*".into()],
                    role: "operator".into(),
                }],
                ..SecurityConfig::default()
            },
            ..GatewayConfig::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn golden_gate_validates_its_paths_and_pass_rate() {
        let mut config = GatewayConfig {
            golden_gate: Some(GoldenGateConfig {
                dataset_path: "dataset.json".into(),
                baseline_path: "baseline.json".into(),
                min_pass_rate: 1.5,
            }),
            ..GatewayConfig::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("min_pass_rate"), "{error}");

        config.golden_gate.as_mut().unwrap().min_pass_rate = 1.0;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn multiple_replicas_require_shared_state_and_shared_audit() {
        let config = GatewayConfig {
            state: StateConfig {
                replicas: 2,
                ..StateConfig::default()
            },
            ..GatewayConfig::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("shared_path"), "{error}");

        let mut config = GatewayConfig {
            state: StateConfig {
                replicas: 2,
                shared_path: Some("/var/lib/limen/state.json".into()),
                ..StateConfig::default()
            },
            ..GatewayConfig::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("audit_log_path"), "{error}");

        config.audit_log_path = Some("/var/log/limen/audit.jsonl".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn replicated_state_can_be_configured_from_the_environment() {
        let mut config = GatewayConfig::default();
        config
            .apply_env_from(|key| match key {
                "LIMEN_REPLICAS" => Some("3".into()),
                "LIMEN_SHARED_STATE_PATH" => Some("/shared/state.json".into()),
                _ => None,
            })
            .unwrap();
        config.audit_log_path = Some("/shared/audit.jsonl".into());
        config.validate().unwrap();
        assert_eq!(config.state.replicas, 3);
        assert_eq!(
            config.state.shared_path.as_deref(),
            Some("/shared/state.json")
        );
    }

    #[test]
    fn audit_compliance_settings_come_from_the_environment() {
        let mut config = GatewayConfig::default();
        config
            .apply_env_from(|key| match key {
                "LIMEN_AUDIT_MAX_BYTES" => Some("2048".into()),
                "LIMEN_AUDIT_MAX_FILES" => Some("12".into()),
                "LIMEN_AUDIT_RETENTION_DAYS" => Some("30".into()),
                "LIMEN_AUDIT_SINK_URL" => Some("https://siem.example/audit".into()),
                "LIMEN_AUDIT_SINK_TOKEN" => Some("secret".into()),
                "LIMEN_AUDIT_SIGNING_KEY" => Some("hmac-key".into()),
                "LIMEN_AUDIT_SINK_TIMEOUT_MS" => Some("1500".into()),
                "LIMEN_AUDIT_ANCHOR_URL" => Some("https://anchor.example/tip".into()),
                "LIMEN_AUDIT_ANCHOR_EVERY" => Some("25".into()),
                "LIMEN_AUDIT_LOG_READS" => Some("false".into()),
                _ => None,
            })
            .unwrap();
        config.validate().unwrap();
        assert_eq!(config.audit.max_bytes, 2048);
        assert_eq!(config.audit.max_files, 12);
        assert_eq!(config.audit.retention_days, 30);
        assert_eq!(config.audit.sink_timeout_ms, 1500);
        assert_eq!(config.audit.anchor_every, 25);
        assert!(!config.audit.log_reads);
        assert_eq!(
            config.audit.sink_url.as_deref(),
            Some("https://siem.example/audit")
        );
        assert_eq!(config.audit.sink_token.as_deref(), Some("secret"));
        assert_eq!(config.audit.signing_key.as_deref(), Some("hmac-key"));
        assert_eq!(
            config.audit.anchor_url.as_deref(),
            Some("https://anchor.example/tip")
        );
    }

    #[test]
    fn cost_alert_thresholds_come_from_the_environment() {
        let mut config = GatewayConfig::default();
        config
            .apply_env_from(|key| match key {
                "LIMEN_COST_ALERT_PCT" => Some("40".into()),
                "LIMEN_COST_ALERT_MIN_USD" => Some("0.0005".into()),
                _ => None,
            })
            .unwrap();
        config.validate().unwrap();
        assert!((config.cost_alert_pct - 40.0).abs() < 1e-9);
        assert!((config.cost_alert_min_usd - 0.0005).abs() < 1e-9);
    }

    #[test]
    fn invalid_audit_timing_fails_closed() {
        let config = GatewayConfig {
            audit: AuditConfig {
                anchor_every: 0,
                ..AuditConfig::default()
            },
            ..GatewayConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_zero_capacity() {
        let config = GatewayConfig {
            bus_capacity: 0,
            ..GatewayConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn require_auth_without_tokens_fails_closed() {
        let mut config = GatewayConfig::default();
        config.security.require_auth = true;
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("no tokens or principals are configured"),
            "{error}"
        );
    }

    #[test]
    fn development_secret_is_rejected_when_identity_is_required() {
        let mut config = GatewayConfig::default();
        config.identity.require_identity = true;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("built-in"), "{error}");

        config.identity.secret = "a-real-secret-from-the-vault".into();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn env_overrides_replace_secrets_and_limits() {
        let mut config = GatewayConfig::default();
        let vars = [
            ("LIMEN_REQUIRE_AUTH", "true"),
            ("LIMEN_AUTH_TOKENS", "alpha, beta ,,gamma"),
            ("LIMEN_MAX_BODY_BYTES", "4096"),
            ("LIMEN_MAX_CONCURRENCY", "32"),
            ("LIMEN_RATE_LIMIT_RPS", "200"),
            ("LIMEN_RATE_LIMIT_BURST", "400"),
            ("LIMEN_IDENTITY_SECRET", "from-the-vault"),
            ("LIMEN_REQUIRE_IDENTITY", "yes"),
            ("LIMEN_TRACE_CAPACITY", "1234"),
            ("LIMEN_JOURNAL_PATH", "/var/lib/limen/bus.jsonl"),
        ];
        config
            .apply_env_from(|key| {
                vars.iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| (*value).to_string())
            })
            .unwrap();
        config.validate().unwrap();

        assert!(config.security.require_auth);
        assert_eq!(config.security.tokens, ["alpha", "beta", "gamma"]);
        assert_eq!(config.security.max_body_bytes, 4096);
        assert_eq!(config.security.max_concurrency, 32);
        assert_eq!(config.security.rate_limit_rps, 200);
        assert_eq!(config.identity.secret, "from-the-vault");
        assert!(config.identity.require_identity);
        assert_eq!(config.trace_capacity, 1234);
        assert_eq!(
            config.journal_path.as_deref(),
            Some("/var/lib/limen/bus.jsonl")
        );
    }

    #[test]
    fn malformed_env_values_are_named_in_the_error() {
        let mut config = GatewayConfig::default();
        let error = config
            .apply_env_from(|key| (key == "LIMEN_MAX_BODY_BYTES").then(|| "lots".to_string()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("LIMEN_MAX_BODY_BYTES"), "{error}");

        let error = config
            .apply_env_from(|key| (key == "LIMEN_REQUIRE_AUTH").then(|| "maybe".to_string()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("LIMEN_REQUIRE_AUTH"), "{error}");
    }

    #[test]
    fn security_defaults_are_production_safe() {
        let security = SecurityConfig::default();
        assert_eq!(security.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(security.max_concurrency, 512);
        assert_eq!(security.rate_limit_rps, 0);
        assert!(security.public_paths.contains(&"/healthz".to_string()));
        assert!(!security.public_paths.contains(&"/v1/invoke".to_string()));
    }

    #[test]
    fn tls_is_opt_in_and_requires_both_halves() {
        assert!(GatewayConfig::default().tls.is_none());

        let mut config = GatewayConfig::default();
        // A lone cert path must be an error, never a silent fallback to HTTP.
        let error = config
            .apply_env_from(|key| {
                (key == "LIMEN_TLS_CERT").then(|| "/etc/limen/cert.pem".to_string())
            })
            .unwrap_err()
            .to_string();
        assert!(error.contains("LIMEN_TLS_KEY"), "{error}");

        config
            .apply_env_from(|key| match key {
                "LIMEN_TLS_CERT" => Some("/etc/limen/cert.pem".into()),
                "LIMEN_TLS_KEY" => Some("/etc/limen/key.pem".into()),
                _ => None,
            })
            .unwrap();
        let tls = config.tls.clone().unwrap();
        assert_eq!(tls.cert_path, "/etc/limen/cert.pem");
        assert_eq!(tls.key_path, "/etc/limen/key.pem");
        assert!(config.validate().is_ok());
    }

    #[test]
    fn audit_trail_path_and_capacity_come_from_the_environment() {
        let mut config = GatewayConfig::default();
        assert!(config.audit_log_path.is_none());
        assert_eq!(config.audit_log_capacity, 5_000);

        config
            .apply_env_from(|key| match key {
                "LIMEN_AUDIT_LOG_PATH" => Some("/var/log/limen/audit.jsonl".into()),
                "LIMEN_AUDIT_LOG_CAPACITY" => Some("250".into()),
                _ => None,
            })
            .unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.audit_log_path.as_deref(),
            Some("/var/log/limen/audit.jsonl")
        );
        assert_eq!(config.audit_log_capacity, 250);

        // An empty value clears the path, which is how a deployment turns the
        // file sink back off without editing the config file.
        config
            .apply_env_from(|key| (key == "LIMEN_AUDIT_LOG_PATH").then(String::new))
            .unwrap();
        assert!(config.audit_log_path.is_none());
    }

    #[test]
    fn zero_audit_capacity_is_rejected() {
        let config = GatewayConfig {
            audit_log_capacity: 0,
            ..GatewayConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn drain_grace_is_bounded() {
        let mut config = GatewayConfig::default();
        assert_eq!(config.runtime.drain_grace_ms, 2_000);
        config
            .apply_env_from(|key| (key == "LIMEN_DRAIN_GRACE_MS").then(|| "999999".to_string()))
            .unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("drain_grace_ms"), "{error}");
    }

    #[test]
    fn blank_tls_paths_are_rejected() {
        let config = GatewayConfig {
            tls: Some(TlsConfig {
                cert_path: "  ".into(),
                key_path: "/etc/limen/key.pem".into(),
            }),
            ..GatewayConfig::default()
        };
        assert!(config.validate().is_err());
    }
}
