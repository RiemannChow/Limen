//! Append-only audit trail.
//!
//! Traces answer "what happened in this request". An audit trail answers a
//! different question: "what did this agent try, and what did we decide" — kept
//! in a form that survives the process and can be handed to someone who was not
//! there. Traces are a bounded in-memory ring that overwrites itself; the trail
//! is a file that only ever grows.
//!
//! Two sinks, one call:
//!
//! * An in-memory ring of the most recent entries, always populated. This backs
//!   `GET /v1/audit/trail` so the trail is inspectable even in the demo, where no
//!   file is configured.
//! * A JSONL file when `audit_log_path` is set. One line per decision, flushed on
//!   every write so a crash loses at most the line being written.
//!
//! Write failures do not fail the request. The decision has already been made and
//! recorded in the trace; turning a full disk into a gateway outage would be the
//! wrong trade. Instead the failure is counted in `limen_audit_write_errors_total`
//! and logged, so it is alertable rather than silent.

use crate::logging;
use limen_core::{LimenError, Result};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Default depth of the in-memory ring.
pub const DEFAULT_CAPACITY: usize = 5_000;

pub struct AuditTrail {
    path: Option<PathBuf>,
    writer: Mutex<Option<BufWriter<File>>>,
    recent: Mutex<VecDeque<Value>>,
    capacity: usize,
    written: AtomicU64,
    write_errors: AtomicU64,
}

impl AuditTrail {
    /// Open the trail. A configured path that cannot be opened is a startup
    /// error: silently running without the audit file an operator asked for is
    /// worse than refusing to start.
    pub fn new(path: Option<&str>, capacity: usize) -> Result<Self> {
        let capacity = capacity.max(1);
        let (path, writer) = match path.map(str::trim).filter(|path| !path.is_empty()) {
            Some(path) => {
                let path = PathBuf::from(path);
                let writer = open_append(&path)?;
                (Some(path), Some(writer))
            }
            None => (None, None),
        };
        Ok(Self {
            path,
            writer: Mutex::new(writer),
            recent: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
            capacity,
            written: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
        })
    }

    /// Record one decision. Never returns an error: see the module docs.
    pub fn record(&self, entry: Value) {
        if let Ok(mut recent) = self.recent.lock() {
            while recent.len() >= self.capacity {
                recent.pop_front();
            }
            recent.push_back(entry.clone());
        }

        let mut guard = match self.writer.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(writer) = guard.as_mut() else {
            return;
        };
        match serde_json::to_vec(&entry) {
            Ok(mut line) => {
                line.push(b'\n');
                match writer.write_all(&line).and_then(|_| writer.flush()) {
                    Ok(()) => {
                        self.written.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => {
                        self.write_errors.fetch_add(1, Ordering::Relaxed);
                        logging::error("audit.write_failed", json!({"error": error.to_string()}));
                    }
                }
            }
            Err(error) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                logging::error(
                    "audit.serialize_failed",
                    json!({"error": error.to_string()}),
                );
            }
        }
    }

    /// Most recent entries, oldest first.
    pub fn recent(&self, limit: usize) -> Vec<Value> {
        let recent = match self.recent.lock() {
            Ok(recent) => recent,
            Err(poisoned) => poisoned.into_inner(),
        };
        let skip = recent.len().saturating_sub(limit.max(1));
        recent.iter().skip(skip).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.recent.lock().map(|recent| recent.len()).unwrap_or(0)
    }

    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    /// Whether a durable file is attached.
    pub fn is_durable(&self) -> bool {
        self.path.is_some()
    }

    pub fn status(&self) -> Value {
        json!({
            "durable": self.is_durable(),
            "path": self.path.as_ref().map(|path| path.display().to_string()),
            "capacity": self.capacity,
            "buffered": self.len(),
            "written": self.written(),
            "write_errors": self.write_errors(),
        })
    }
}

fn open_append(path: &Path) -> Result<BufWriter<File>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(LimenError::InvalidInput(format!(
                "audit log directory {} does not exist",
                parent.display()
            )));
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| {
            LimenError::Storage(format!("cannot open audit log {}: {error}", path.display()))
        })?;
    Ok(BufWriter::new(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_path(tag: &str) -> PathBuf {
        let unique = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "limen-audit-{tag}-{}-{unique}.jsonl",
            std::process::id()
        ))
    }

    #[test]
    fn in_memory_ring_keeps_the_newest_entries_in_order() {
        let trail = AuditTrail::new(None, 3).unwrap();
        assert!(!trail.is_durable());
        for i in 0..5 {
            trail.record(json!({"n": i}));
        }
        assert_eq!(trail.len(), 3);
        let recent = trail.recent(10);
        let values: Vec<i64> = recent
            .iter()
            .map(|entry| entry["n"].as_i64().unwrap())
            .collect();
        assert_eq!(values, [2, 3, 4]);
        assert_eq!(trail.recent(2).len(), 2);
        assert_eq!(trail.written(), 0, "no file, nothing written");
    }

    #[test]
    fn durable_trail_appends_jsonl() {
        let path = temp_path("append");
        {
            let trail = AuditTrail::new(Some(path.to_str().unwrap()), 10).unwrap();
            assert!(trail.is_durable());
            trail.record(json!({"decision": "allow", "agent_id": "planner"}));
            trail.record(json!({"decision": "deny", "agent_id": "planner"}));
            assert_eq!(trail.written(), 2);
            assert_eq!(trail.write_errors(), 0);
        }

        let mut text = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "one line per decision");
        for line in &lines {
            serde_json::from_str::<Value>(line).unwrap();
        }
        assert!(lines[0].contains("\"allow\""));
        assert!(lines[1].contains("\"deny\""));

        // A second process (or restart) must append, not truncate.
        let trail = AuditTrail::new(Some(path.to_str().unwrap()), 10).unwrap();
        trail.record(json!({"decision": "escalate"}));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3, "append, never truncate");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_directory_is_a_startup_error() {
        let path = std::env::temp_dir()
            .join("limen-audit-no-such-dir")
            .join("trail.jsonl");
        let error = AuditTrail::new(Some(path.to_str().unwrap()), 10)
            .err()
            .expect("a missing directory must fail");
        assert!(error.to_string().contains("does not exist"), "{error}");
    }

    #[test]
    fn blank_path_disables_the_file_sink() {
        let trail = AuditTrail::new(Some("   "), 10).unwrap();
        assert!(!trail.is_durable());
        trail.record(json!({"decision": "allow"}));
        assert_eq!(trail.len(), 1);
    }

    #[test]
    fn status_reports_the_sink_without_leaking_entries() {
        let trail = AuditTrail::new(None, 7).unwrap();
        trail.record(json!({"decision": "allow", "secret": "do-not-leak"}));
        let status = trail.status();
        assert_eq!(status["durable"], false);
        assert_eq!(status["capacity"], 7);
        assert_eq!(status["buffered"], 1);
        assert!(!status.to_string().contains("do-not-leak"));
    }
}
