//! Durable per-task channels with explicit upstream backpressure.

use crate::model::{Backpressure, BusStats, Message, MessageKind, SendOutcome, Task, TaskState};
use limen_core::{LimenError, LimenModule, Result};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[derive(Default)]
struct BusInner {
    tasks: BTreeMap<String, Task>,
    queues: BTreeMap<String, VecDeque<Message>>,
    log: BTreeMap<String, Vec<Message>>,
    cursors: BTreeMap<(String, String), u64>,
    next_seq: u64,
    backpressure_events: u64,
    rejected: u64,
}

pub struct Bus {
    inner: Mutex<BusInner>,
    notifier: Condvar,
    journal: Option<Mutex<File>>,
}

impl LimenModule for Bus {
    fn name(&self) -> &'static str {
        "limen-bus"
    }
}

impl Default for Bus {
    fn default() -> Self {
        Self::new()
    }
}

impl Bus {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(BusInner::default()),
            notifier: Condvar::new(),
            journal: None,
        }
    }

    /// Create a bus whose message log is replayed from an append-only JSONL file.
    pub fn with_journal(path: impl AsRef<Path>) -> Result<Self> {
        let reader = OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(path.as_ref())?;
        let writer = OpenOptions::new().append(true).open(path.as_ref())?;
        let mut inner = BusInner::default();
        for line in BufReader::new(reader).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let message: Message = serde_json::from_str(&line)?;
            inner.next_seq = inner.next_seq.max(message.seq + 1);
            let task_id = message.task_id.clone();
            let owner = message.to_agent.clone();
            let created = message.ts_ms;
            inner
                .log
                .entry(task_id.clone())
                .or_default()
                .push(message.clone());
            inner
                .queues
                .entry(task_id.clone())
                .or_insert_with(VecDeque::new)
                .push_back(message);
            inner.tasks.entry(task_id.clone()).or_insert_with(|| Task {
                id: task_id,
                state: TaskState::Working,
                owner,
                created_ms: created,
                updated_ms: created,
                capacity: 1024,
                high_watermark: 0.8,
                metadata: BTreeMap::new(),
            });
        }
        Ok(Self {
            inner: Mutex::new(inner),
            notifier: Condvar::new(),
            journal: Some(Mutex::new(writer)),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, BusInner>> {
        self.inner
            .lock()
            .map_err(|_| LimenError::Storage("bus lock poisoned".into()))
    }

    fn journal_message(&self, message: &Message) -> Result<()> {
        if let Some(journal) = &self.journal {
            let mut file = journal
                .lock()
                .map_err(|_| LimenError::Storage("journal lock poisoned".into()))?;
            serde_json::to_writer(&mut *file, message)?;
            file.write_all(b"\n")?;
            file.flush()?;
        }
        Ok(())
    }

    pub fn create_task(
        &self,
        id: impl Into<String>,
        owner: impl Into<String>,
        capacity: usize,
    ) -> Result<Task> {
        let id = id.into();
        if capacity == 0 {
            return Err(LimenError::InvalidInput("capacity must be positive".into()));
        }
        let mut inner = self.lock()?;
        if inner.tasks.contains_key(&id) {
            return Err(LimenError::InvalidInput(format!(
                "task `{id}` already exists"
            )));
        }
        let now = limen_core::now_ms();
        let task = Task {
            id: id.clone(),
            state: TaskState::Submitted,
            owner: owner.into(),
            created_ms: now,
            updated_ms: now,
            capacity: capacity.max(1),
            high_watermark: 0.8,
            metadata: BTreeMap::new(),
        };
        inner.tasks.insert(id.clone(), task.clone());
        inner.queues.insert(id.clone(), VecDeque::new());
        inner.log.insert(id, Vec::new());
        Ok(task)
    }

    pub fn task(&self, id: &str) -> Result<Task> {
        self.lock()?
            .tasks
            .get(id)
            .cloned()
            .ok_or_else(|| LimenError::NotFound(format!("task `{id}`")))
    }

    pub fn tasks(&self) -> Vec<Task> {
        self.lock()
            .map(|inner| inner.tasks.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Validate and record an A2A task state transition in the durable log.
    pub fn transition(&self, id: &str, next: TaskState, reason: &str) -> Result<Task> {
        let mut inner = self.lock()?;
        let current = inner
            .tasks
            .get(id)
            .cloned()
            .ok_or_else(|| LimenError::NotFound(format!("task `{id}`")))?;
        if !current.state.can_transition_to(next) {
            return Err(LimenError::InvalidTransition(format!(
                "{} -> {}: {}",
                current.state.as_str(),
                next.as_str(),
                reason
            )));
        }
        let mut task = current.clone();
        task.state = next;
        task.updated_ms = limen_core::now_ms();
        inner.tasks.insert(id.to_string(), task.clone());

        let mut message = Message::new(
            id,
            "limen-bus",
            current.owner.as_str(),
            MessageKind::Status,
            json!({
                "from": current.state.as_str(),
                "to": next.as_str(),
                "reason": reason,
            }),
            "bus",
        );
        message.seq = inner.next_seq;
        inner.next_seq += 1;
        inner
            .log
            .entry(id.to_string())
            .or_default()
            .push(message.clone());
        drop(inner);
        self.journal_message(&message)?;
        Ok(task)
    }

    /// Enqueue a message. At/above the high watermark the caller receives a
    /// backpressure signal it can propagate to its upstream agent.
    pub fn send(&self, message: Message) -> Result<SendOutcome> {
        let mut inner = self.lock()?;
        let task = inner
            .tasks
            .get(&message.task_id)
            .cloned()
            .ok_or_else(|| LimenError::NotFound(format!("task `{}`", message.task_id)))?;
        if task.state.is_terminal() {
            return Err(LimenError::InvalidTransition(format!(
                "task `{}` is {}",
                message.task_id,
                task.state.as_str()
            )));
        }
        let queued = inner.queues.get(&message.task_id).map_or(0, VecDeque::len) + 1;
        if queued > task.capacity {
            inner.rejected += 1;
            return Err(LimenError::Capacity(format!(
                "task `{}` queue full ({}/{})",
                message.task_id,
                queued - 1,
                task.capacity
            )));
        }

        let seq = inner.next_seq;
        inner.next_seq += 1;
        let mut message = message;
        message.seq = seq;
        inner
            .queues
            .entry(message.task_id.clone())
            .or_default()
            .push_back(message.clone());
        inner
            .log
            .entry(message.task_id.clone())
            .or_default()
            .push(message.clone());

        let pressure = queued as f64 / task.capacity as f64;
        let backpressure = if pressure >= task.high_watermark {
            inner.backpressure_events += 1;
            Some(Backpressure {
                queued,
                capacity: task.capacity,
                pressure,
                retry_after_ms: ((pressure - 0.5) * 2000.0).max(50.0) as u64,
            })
        } else {
            None
        };
        drop(inner);
        self.notifier.notify_one();
        self.journal_message(&message)?;
        Ok(SendOutcome {
            seq: message.seq,
            backpressure,
        })
    }

    /// Deliver the next message to a consumer. Delivered messages stay in the
    /// durable log; `ack` records progress for that consumer.
    pub fn recv(&self, task_id: &str, consumer: &str, wait_ms: u64) -> Result<Option<Message>> {
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let mut inner = self.lock()?;
            if let Some(message) = inner.queues.get_mut(task_id).and_then(VecDeque::pop_front) {
                inner
                    .cursors
                    .insert((task_id.to_string(), consumer.to_string()), message.seq);
                drop(inner);
                return Ok(Some(message));
            }
            if wait_ms == 0 || Instant::now() >= deadline {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let (_guard, _) = self
                .notifier
                .wait_timeout(inner, remaining)
                .map_err(|_| LimenError::Storage("bus lock poisoned".into()))?;
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    pub fn ack(&self, task_id: &str, consumer: &str, seq: u64) -> Result<()> {
        let mut inner = self.lock()?;
        let entry = inner
            .cursors
            .entry((task_id.to_string(), consumer.to_string()));
        entry
            .and_modify(|current| *current = (*current).max(seq))
            .or_insert(seq);
        Ok(())
    }

    pub fn cursor(&self, task_id: &str, consumer: &str) -> u64 {
        self.lock()
            .ok()
            .and_then(|inner| {
                inner
                    .cursors
                    .get(&(task_id.to_string(), consumer.to_string()))
                    .copied()
            })
            .unwrap_or(0)
    }

    /// Replay the immutable log for audit or debugging.
    pub fn replay(
        &self,
        task_id: &str,
        from_seq: u64,
        kinds: Option<&[MessageKind]>,
    ) -> Result<Vec<Message>> {
        let inner = self.lock()?;
        Ok(inner
            .log
            .get(task_id)
            .map(|messages| {
                messages
                    .iter()
                    .filter(|message| message.seq >= from_seq)
                    .filter(|message| {
                        kinds
                            .map(|allowed| allowed.contains(&message.kind))
                            .unwrap_or(true)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }

    pub fn pending(&self, task_id: &str) -> usize {
        self.lock()
            .ok()
            .and_then(|inner| inner.queues.get(task_id).map(VecDeque::len))
            .unwrap_or(0)
    }

    pub fn stats(&self) -> BusStats {
        let inner = match self.lock() {
            Ok(inner) => inner,
            Err(_) => return BusStats::default(),
        };
        BusStats {
            tasks: inner.tasks.len(),
            queued: inner.queues.values().map(VecDeque::len).sum(),
            replayable: inner.log.values().map(Vec::len).sum(),
            backpressure_events: inner.backpressure_events,
            rejected: inner.rejected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn message(task: &str, index: usize) -> Message {
        Message::new(
            task,
            "planner",
            "executor",
            MessageKind::Delegate,
            json!({"index": index}),
            "trace-1",
        )
    }

    #[test]
    fn backpressure_is_signalled_before_the_queue_fills() {
        let bus = Bus::new();
        bus.create_task("t1", "executor", 10).unwrap();
        let mut signalled = false;
        for index in 0..10 {
            let outcome = bus.send(message("t1", index)).unwrap();
            if let Some(pressure) = outcome.backpressure {
                signalled = true;
                assert!(pressure.pressure >= 0.8);
            }
        }
        assert!(signalled);
        assert!(bus.send(message("t1", 10)).is_err());
        assert_eq!(bus.stats().rejected, 1);
    }

    #[test]
    fn replay_is_deterministic_and_includes_state_transitions() {
        let bus = Bus::new();
        bus.create_task("t2", "executor", 32).unwrap();
        bus.send(message("t2", 0)).unwrap();
        let delivered = bus.recv("t2", "executor", 0).unwrap().unwrap();
        assert_eq!(delivered.seq, 0);
        bus.ack("t2", "executor", delivered.seq).unwrap();
        bus.transition("t2", TaskState::Working, "started").unwrap();
        bus.send(message("t2", 1)).unwrap();
        let all = bus.replay("t2", 0, None).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(bus.cursor("t2", "executor"), 0);
        let artifacts = bus.replay("t2", 0, Some(&[MessageKind::Status])).unwrap();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(
            all.first().unwrap().seq,
            bus.replay("t2", 0, None).unwrap()[0].seq
        );
    }

    #[test]
    fn invalid_transitions_are_rejected() {
        let bus = Bus::new();
        bus.create_task("t3", "executor", 4).unwrap();
        assert!(bus.transition("t3", TaskState::Completed, "skip").is_err());
        bus.transition("t3", TaskState::Working, "start").unwrap();
        bus.transition("t3", TaskState::Completed, "done").unwrap();
        assert!(bus
            .transition("t3", TaskState::Working, "resurrect")
            .is_err());
    }

    #[test]
    fn journal_restores_messages_after_restart() {
        let path = std::env::temp_dir().join(format!(
            "limen-bus-{}-{}.jsonl",
            std::process::id(),
            limen_core::now_ms()
        ));
        {
            let bus = Bus::with_journal(&path).unwrap();
            bus.create_task("t4", "executor", 16).unwrap();
            bus.send(message("t4", 0)).unwrap();
            bus.send(message("t4", 1)).unwrap();
        }
        let restored = Bus::with_journal(&path).unwrap();
        assert_eq!(restored.replay("t4", 0, None).unwrap().len(), 2);
        let _ = std::fs::remove_file(&path);
    }
}
