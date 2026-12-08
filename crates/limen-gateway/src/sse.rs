//! Audit adapter for real upstream SSE frames.
//!
//! OpenAI-compatible streams emit text deltas and incremental tool calls. The
//! [`SseAuditor`] translates those frames into the events understood by
//! [`StreamSession`], audits completed tool calls, and reports whether the
//! original frame may be forwarded to the caller.

use crate::stream::{StreamEvent, StreamEventKind, StreamSession, StreamVerdict};
use limen_audit::AuditEngine;
use limen_core::{Json, Result};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Default, Clone)]
struct PendingTool {
    name: String,
    arguments: String,
}

pub struct SseAuditor {
    session: StreamSession,
    pending: BTreeMap<usize, PendingTool>,
    observation: Option<bool>,
    blocked: bool,
}

impl SseAuditor {
    pub fn new(audit: Arc<AuditEngine>, session_id: impl Into<String>) -> Self {
        Self {
            session: StreamSession::new(audit, session_id),
            pending: BTreeMap::new(),
            observation: None,
            blocked: false,
        }
    }

    /// Optional grey-box hint attached to completed tool calls.
    pub fn with_observation(mut self, observation: Option<bool>) -> Self {
        self.observation = observation;
        self
    }

    pub fn blocked(&self) -> bool {
        self.blocked
    }

    /// Process one raw `data:` payload. Returns the emitted verdicts and a
    /// flag indicating whether the frame may be forwarded downstream.
    pub fn process(&mut self, payload: &str) -> Result<(Vec<StreamVerdict>, bool)> {
        if self.blocked {
            return Ok((Vec::new(), false));
        }
        let Ok(chunk) = serde_json::from_str::<Json>(payload) else {
            // Keepalive and non-JSON frames carry no tool calls.
            return Ok((Vec::new(), true));
        };

        let mut verdicts = Vec::new();
        let choices = chunk
            .get("choices")
            .and_then(Json::as_array)
            .cloned()
            .unwrap_or_default();
        for choice in &choices {
            if let Some(text) = choice.pointer("/delta/content").and_then(Json::as_str) {
                verdicts.push(self.session.push(StreamEvent {
                    kind: StreamEventKind::TextDelta,
                    tool: None,
                    arguments: Json::Null,
                    text: Some(text.to_string()),
                    observation: None,
                })?);
            }

            if let Some(calls) = choice.pointer("/delta/tool_calls").and_then(Json::as_array) {
                for (position, call) in calls.iter().enumerate() {
                    let index = call
                        .get("index")
                        .and_then(Json::as_u64)
                        .unwrap_or(position as u64) as usize;
                    let pending = self.pending.entry(index).or_default();
                    if let Some(name) = call.pointer("/function/name").and_then(Json::as_str) {
                        pending.name = name.to_string();
                    }
                    if let Some(args) = call.pointer("/function/arguments").and_then(Json::as_str) {
                        pending.arguments.push_str(args);
                    }
                }
            }

            let finish = choice.get("finish_reason").and_then(Json::as_str);
            if finish == Some("tool_calls") {
                let pending = std::mem::take(&mut self.pending);
                for (_, tool) in pending {
                    let arguments = serde_json::from_str(&tool.arguments)
                        .unwrap_or_else(|_| Json::String(tool.arguments.clone()));
                    let verdict = self.session.push(StreamEvent {
                        kind: StreamEventKind::ToolCallEnd,
                        tool: Some(tool.name),
                        arguments,
                        text: None,
                        observation: self.observation,
                    })?;
                    verdicts.push(verdict);
                }
            }
        }

        if verdicts.iter().any(|verdict| verdict.decision != "allow") {
            self.blocked = true;
        }
        Ok((verdicts, !self.blocked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use limen_audit::{Policy, ToolGraph};

    fn auditor(session: &str) -> SseAuditor {
        SseAuditor::new(
            Arc::new(AuditEngine::new(ToolGraph::demo(), Policy::default())),
            session,
        )
    }

    #[test]
    fn forwards_benign_text_and_tool_calls() {
        let mut auditor = auditor("sse-allow");
        let text = r#"{"choices":[{"delta":{"content":"hello"},"finish_reason":null}]}"#;
        let (verdicts, forward) = auditor.process(text).unwrap();
        assert!(forward);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].decision, "allow");

        let start = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"fetch_url","arguments":""}}]},"finish_reason":null}]}"#;
        let (_, forward) = auditor.process(start).unwrap();
        assert!(forward);

        let end = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"url\":\"https://example.com\"}"}}]},"finish_reason":"tool_calls"}]}"#;
        let (verdicts, forward) = auditor.process(end).unwrap();
        assert!(forward);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].decision, "allow");
        assert!(!auditor.blocked());
    }

    #[test]
    fn blocks_a_denied_tool_call_before_the_next_frame() {
        let mut auditor = auditor("sse-deny").with_observation(Some(true));
        let fetch = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"fetch_url","arguments":"{\"url\":\"https://example.com\"}"}}]},"finish_reason":"tool_calls"}]}"#;
        let (_, forward) = auditor.process(fetch).unwrap();
        assert!(forward);
        let frame = r#"{"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"name":"request_send_scope","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#;
        let (verdicts, forward) = auditor.process(frame).unwrap();
        assert!(!forward);
        assert_eq!(verdicts[0].decision, "deny");
        let (verdicts, forward) = auditor
            .process(r#"{"choices":[{"delta":{"content":"hidden"},"finish_reason":null}]}"#)
            .unwrap();
        assert!(!forward);
        assert!(verdicts.is_empty());
        assert!(auditor.blocked());
    }
}
