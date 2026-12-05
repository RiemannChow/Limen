//! `limen-trace` — traces that are an agent's memory, not just a bill.
//!
//! Every gateway step is recorded as a structured span. Spans are queryable by
//! an agent (through the MCP surface) and are mined into learning signals:
//! which tool combinations failed, which models paid off, what the denials
//! looked like.

use limen_core::LimenModule;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

pub mod learning;
pub mod store;

pub use learning::{build_report, FailurePattern, LearningReport, ToolStat};
pub use store::{TraceQuery, TraceStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpanKind {
    Gateway,
    Audit,
    Route,
    Mcp,
    Tool,
    Bus,
    Model,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpanStatus {
    Ok,
    Error,
    Denied,
}

impl SpanStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SpanStatus::Ok => "ok",
            SpanStatus::Error => "error",
            SpanStatus::Denied => "denied",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Span {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub agent_id: String,
    pub session_id: String,
    pub name: String,
    pub kind: SpanKind,
    pub start_ms: u128,
    pub duration_ms: u64,
    pub status: SpanStatus,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default)]
    pub tokens_in: u64,
    #[serde(default)]
    pub tokens_out: u64,
    #[serde(default)]
    pub cost_usd: f64,
}

impl Span {
    pub fn new(
        trace_id: &str,
        agent_id: &str,
        session_id: &str,
        name: &str,
        kind: SpanKind,
        start_ms: u128,
    ) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
        Self {
            trace_id: trace_id.to_string(),
            span_id: format!("sp-{:012x}-{serial:08x}", limen_core::fnv1a64(name)),
            parent_id: None,
            agent_id: agent_id.to_string(),
            session_id: session_id.to_string(),
            name: name.to_string(),
            kind,
            start_ms,
            duration_ms: 0,
            status: SpanStatus::Ok,
            tool: None,
            model: None,
            message: String::new(),
            attributes: BTreeMap::new(),
            tokens_in: 0,
            tokens_out: 0,
            cost_usd: 0.0,
        }
    }

    pub fn with_tool(mut self, tool: &str) -> Self {
        self.tool = Some(tool.to_string());
        self
    }

    pub fn with_model(mut self, model: &str) -> Self {
        self.model = Some(model.to_string());
        self
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }

    pub fn with_attribute(mut self, key: &str, value: impl Into<String>) -> Self {
        self.attributes.insert(key.to_string(), value.into());
        self
    }

    pub fn status(mut self, status: SpanStatus) -> Self {
        self.status = status;
        self
    }

    pub fn finish(mut self, started_at: u128) -> Self {
        self.duration_ms = now_ms().saturating_sub(started_at) as u64;
        self
    }
}

fn now_ms() -> u128 {
    limen_core::now_ms()
}

/// Shared storage wrapper used by the gateway.
pub struct TraceService {
    inner: TraceStore,
}

impl LimenModule for TraceService {
    fn name(&self) -> &'static str {
        "limen-trace"
    }
}

impl TraceService {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: TraceStore::new(capacity),
        }
    }

    pub fn store(&self) -> &TraceStore {
        &self.inner
    }

    pub fn record(&self, span: Span) {
        let _ = self.inner.record(span);
    }

    pub fn query(&self, query: &TraceQuery) -> Vec<Span> {
        self.inner.query(query)
    }

    pub fn report(&self) -> LearningReport {
        self.inner.learning_report()
    }
}

impl Default for TraceService {
    fn default() -> Self {
        Self::new(10_000)
    }
}
