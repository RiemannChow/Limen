//! Append-only span log with filtered search.

use crate::learning::{build_report, LearningReport};
use crate::{Span, SpanKind, SpanStatus};
use limen_core::{LimenError, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TraceQuery {
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    /// Tenant namespace recorded on the span.
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub status: Option<SpanStatus>,
    #[serde(default)]
    pub kind: Option<SpanKind>,
    /// Case-insensitive substring over message and attributes.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub since_ms: Option<u128>,
    #[serde(default)]
    pub limit: usize,
}

impl TraceQuery {
    fn limit(&self) -> usize {
        if self.limit == 0 {
            100
        } else {
            self.limit
        }
    }

    fn matches(&self, span: &Span) -> bool {
        if let Some(trace_id) = &self.trace_id {
            if &span.trace_id != trace_id {
                return false;
            }
        }
        if let Some(agent_id) = &self.agent_id {
            if &span.agent_id != agent_id {
                return false;
            }
        }
        if let Some(session_id) = &self.session_id {
            if &span.session_id != session_id {
                return false;
            }
        }
        if let Some(tool) = &self.tool {
            if span.tool.as_deref() != Some(tool.as_str()) {
                return false;
            }
        }
        if let Some(tenant) = &self.tenant {
            if span.attributes.get("tenant").map(String::as_str) != Some(tenant.as_str()) {
                return false;
            }
        }
        if let Some(status) = self.status {
            if span.status != status {
                return false;
            }
        }
        if let Some(kind) = self.kind {
            if span.kind != kind {
                return false;
            }
        }
        if let Some(since) = self.since_ms {
            if span.start_ms < since {
                return false;
            }
        }
        if let Some(q) = &self.q {
            let needle = q.to_ascii_lowercase();
            let haystack = format!(
                "{} {} {}",
                span.name,
                span.message,
                span.attributes
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .to_ascii_lowercase();
            if !haystack.contains(&needle) {
                return false;
            }
        }
        true
    }
}

pub struct TraceStore {
    /// Ring of recent spans, oldest at the front.
    ///
    /// A `VecDeque` rather than a `Vec`: eviction happens on every record once
    /// the store is full, and `Vec::remove(0)` shifts the entire ring — O(n) per
    /// span at exactly the moment the gateway is busiest. `pop_front` is O(1).
    spans: RwLock<VecDeque<Span>>,
    max_spans: usize,
    dropped: AtomicU64,
}

impl TraceStore {
    pub fn new(max_spans: usize) -> Self {
        Self {
            spans: RwLock::new(VecDeque::new()),
            max_spans: max_spans.max(1),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn record(&self, span: Span) -> Result<()> {
        let mut spans = self
            .spans
            .write()
            .map_err(|_| LimenError::Storage("trace lock poisoned".into()))?;
        while spans.len() >= self.max_spans {
            spans.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        spans.push_back(span);
        Ok(())
    }

    pub fn query(&self, query: &TraceQuery) -> Vec<Span> {
        let spans = match self.spans.read() {
            Ok(spans) => spans,
            Err(_) => return Vec::new(),
        };
        let mut found: Vec<Span> = spans
            .iter()
            .filter(|span| query.matches(span))
            .cloned()
            .collect();
        if found.len() > query.limit() {
            found.reverse();
            found.truncate(query.limit());
            found.reverse();
        }
        found
    }

    pub fn trace(&self, trace_id: &str) -> Vec<Span> {
        self.query(&TraceQuery {
            trace_id: Some(trace_id.to_string()),
            limit: 1000,
            ..TraceQuery::default()
        })
    }

    pub fn len(&self) -> usize {
        self.spans.read().map(|s| s.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn clear(&self) {
        if let Ok(mut spans) = self.spans.write() {
            spans.clear();
        }
    }

    pub fn learning_report(&self) -> LearningReport {
        // Contiguous once, at report time, instead of paying for it per record.
        let spans: Vec<Span> = match self.spans.read() {
            Ok(spans) => spans.iter().cloned().collect(),
            Err(_) => return build_report(&[]),
        };
        build_report(&spans)
    }

    pub fn export_json(&self) -> Result<String> {
        let spans = self
            .spans
            .read()
            .map_err(|_| LimenError::Storage("trace lock poisoned".into()))?;
        Ok(serde_json::to_string(&*spans)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SpanStatus;

    fn span(trace: &str, tool: &str, status: SpanStatus) -> Span {
        let mut span = Span::new(trace, "agent", "session", "call", SpanKind::Tool, 1);
        span.tool = Some(tool.to_string());
        span.status = status;
        span
    }

    #[test]
    fn filters_and_caps_results() {
        let store = TraceStore::new(100);
        store
            .record(span("t1", "fetch_url", SpanStatus::Ok))
            .unwrap();
        store
            .record(span("t1", "send_email", SpanStatus::Denied))
            .unwrap();
        store
            .record(span("t2", "fetch_url", SpanStatus::Error))
            .unwrap();
        assert_eq!(store.query(&TraceQuery::default()).len(), 3);
        assert_eq!(
            store
                .query(&TraceQuery {
                    tool: Some("fetch_url".into()),
                    ..TraceQuery::default()
                })
                .len(),
            2
        );
        assert_eq!(
            store
                .query(&TraceQuery {
                    status: Some(SpanStatus::Denied),
                    ..TraceQuery::default()
                })
                .len(),
            1
        );
        assert_eq!(store.trace("t1").len(), 2);
    }

    #[test]
    fn ring_buffer_drops_oldest() {
        let store = TraceStore::new(2);
        for i in 0..5 {
            store
                .record(span(&format!("t{i}"), "tool", SpanStatus::Ok))
                .unwrap();
        }
        assert_eq!(store.len(), 2);
        assert_eq!(store.dropped(), 3);
        assert_eq!(store.trace("t4").len(), 1);

        // Order must survive eviction: the ring keeps insertion order, so the
        // newest two come back oldest-first.
        let kept = store.query(&TraceQuery::default());
        let order: Vec<&str> = kept.iter().map(|span| span.trace_id.as_str()).collect();
        assert_eq!(order, ["t3", "t4"]);
    }

    #[test]
    fn eviction_stays_correct_past_the_capacity() {
        // Regression guard for the O(n) `Vec::remove(0)` this replaced: a long
        // run must not lose, duplicate or reorder anything.
        let store = TraceStore::new(16);
        for i in 0..1000 {
            store
                .record(span(&format!("t{i}"), "tool", SpanStatus::Ok))
                .unwrap();
        }
        assert_eq!(store.len(), 16);
        assert_eq!(store.dropped(), 984);
        let kept = store.query(&TraceQuery::default());
        assert_eq!(kept.first().unwrap().trace_id, "t984");
        assert_eq!(kept.last().unwrap().trace_id, "t999");
    }
}
