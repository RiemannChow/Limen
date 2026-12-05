//! A2A task and message data model.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TaskState {
    #[default]
    Submitted,
    Working,
    InputRequired,
    Completed,
    Failed,
    Canceled,
}

impl TaskState {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskState::Submitted => "submitted",
            TaskState::Working => "working",
            TaskState::InputRequired => "input-required",
            TaskState::Completed => "completed",
            TaskState::Failed => "failed",
            TaskState::Canceled => "canceled",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TaskState::Completed | TaskState::Failed | TaskState::Canceled
        )
    }

    pub fn can_transition_to(self, next: TaskState) -> bool {
        match self {
            TaskState::Submitted => matches!(
                next,
                TaskState::Working
                    | TaskState::InputRequired
                    | TaskState::Failed
                    | TaskState::Canceled
            ),
            TaskState::Working => matches!(
                next,
                TaskState::InputRequired
                    | TaskState::Completed
                    | TaskState::Failed
                    | TaskState::Canceled
            ),
            TaskState::InputRequired => matches!(
                next,
                TaskState::Working | TaskState::Completed | TaskState::Failed | TaskState::Canceled
            ),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageKind {
    Task,
    Delegate,
    Artifact,
    Status,
    Error,
}

impl MessageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MessageKind::Task => "task",
            MessageKind::Delegate => "delegate",
            MessageKind::Artifact => "artifact",
            MessageKind::Status => "status",
            MessageKind::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Monotonic sequence assigned by the bus; stable across replay.
    pub seq: u64,
    pub task_id: String,
    pub from_agent: String,
    pub to_agent: String,
    pub kind: MessageKind,
    pub payload: Value,
    pub ts_ms: u128,
    pub trace_id: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl Message {
    pub fn new(
        task_id: impl Into<String>,
        from_agent: impl Into<String>,
        to_agent: impl Into<String>,
        kind: MessageKind,
        payload: Value,
        trace_id: impl Into<String>,
    ) -> Self {
        Self {
            seq: 0,
            task_id: task_id.into(),
            from_agent: from_agent.into(),
            to_agent: to_agent.into(),
            kind,
            payload,
            ts_ms: limen_core::now_ms(),
            trace_id: trace_id.into(),
            labels: BTreeMap::new(),
        }
    }

    pub fn with_label(mut self, key: &str, value: impl Into<String>) -> Self {
        self.labels.insert(key.to_string(), value.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub state: TaskState,
    pub owner: String,
    pub created_ms: u128,
    pub updated_ms: u128,
    pub capacity: usize,
    /// Queue occupancy at which upstream agents receive a backpressure signal.
    pub high_watermark: f64,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Backpressure {
    pub queued: usize,
    pub capacity: usize,
    pub pressure: f64,
    /// Hint the upstream agent should wait before sending again.
    pub retry_after_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendOutcome {
    pub seq: u64,
    pub backpressure: Option<Backpressure>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BusStats {
    pub tasks: usize,
    pub queued: usize,
    pub replayable: usize,
    pub backpressure_events: u64,
    pub rejected: u64,
}
