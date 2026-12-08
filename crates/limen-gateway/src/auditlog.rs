//! Append-only, tamper-evident audit trail.
//!
//! Traces answer "what happened in this request". An audit trail answers a
//! different question: who did what, when, and what did we decide — kept in a
//! form that survives the process and can be handed to someone who was not
//! there.
//!
//! Two kinds of entry share one chain:
//!
//! * `decision` — the verdict on an agent turn.
//! * `change` — a mutation of gateway state (golden baseline, policy feedback,
//!   cache pin, agent-card issuance).
//!
//! The chain is the tamper-evidence. Every entry carries `seq`, `prev` and a
//! SHA-256 `hash` over its canonical JSON plus the previous hash, so deleting,
//! reordering or editing any line breaks the chain at that point. FNV would be
//! cheaper but it is not collision-resistant and therefore cannot support this
//! claim; `ring` is already linked for rustls, so SHA-256 adds no new stack.
//!
//! Two sinks, one call:
//!
//! * An in-memory ring, always populated, which backs `GET /v1/audit/trail` so
//!   the trail is inspectable even in the demo with no file configured.
//! * A JSONL file when `audit_log_path` is set. One line per entry, flushed on
//!   every write so a crash loses at most the line being written.
//!
//! Write failures do not fail the request. The decision has already been made and
//! recorded in the trace; turning a full disk into a gateway outage would be the
//! wrong trade. Instead the failure is counted in `limen_audit_write_errors_total`
//! and logged, so it is alertable rather than silent.

use crate::logging;
use limen_core::{LimenError, Result};
use ring::digest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Depth of the in-memory ring.
pub const DEFAULT_CAPACITY: usize = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub source: String,
    pub checked: u64,
    /// Sequence number of the first broken link, if any.
    pub first_break: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug)]
struct State {
    recent: VecDeque<Value>,
    seq: u64,
    hash: String,
}

pub struct AuditTrail {
    path: Option<PathBuf>,
    writer: Mutex<Option<BufWriter<File>>>,
    /// The ring and the chain tip live under one lock. The writer is taken while
    /// this lock is held, so file order always matches sequence order even when
    /// two requests finish at the same moment.
    state: Mutex<State>,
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
        // Resume the chain from the file's tail. Restarting at seq 1 with an
        // empty `prev` would silently break a trail that was perfectly valid
        // before the process went down.
        let (mut seq, mut hash) = (0u64, String::new());
        if let Some(path) = &path {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines().filter(|line| !line.trim().is_empty()) {
                    if let Ok(entry) = serde_json::from_str::<Value>(line) {
                        if let (Some(number), Some(digest)) =
                            (entry["seq"].as_u64(), entry["hash"].as_str())
                        {
                            seq = number;
                            hash = digest.to_string();
                        }
                    }
                }
            }
        }
        Ok(Self {
            path,
            writer: Mutex::new(writer),
            state: Mutex::new(State {
                recent: VecDeque::with_capacity(capacity.min(1024)),
                seq,
                hash,
            }),
            capacity,
            written: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
        })
    }

    /// Append one entry to the chain and both sinks. Never returns an error:
    /// see the module docs.
    pub fn record(&self, mut entry: Value) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.seq += 1;
        entry["seq"] = json!(state.seq);
        entry["prev"] = json!(state.hash);
        let canonical = canonical(&entry);
        let hash = chain_hash(state.seq, &state.hash, &canonical);
        entry["hash"] = json!(hash);
        state.hash = hash;

        while state.recent.len() >= self.capacity {
            state.recent.pop_front();
        }
        state.recent.push_back(entry.clone());
        // Hold the chain lock across the write: file order must equal seq order.
        self.write_line(&entry);
    }

    /// Record a state mutation. `actor` is produced by the auth middleware and
    /// never contains a credential: a verified principal or a token fingerprint.
    pub fn record_change(
        &self,
        actor: Value,
        action: &str,
        target: &str,
        digest: Option<&str>,
        detail: Value,
    ) {
        self.record(json!({
            "kind": "change",
            "actor": actor,
            "action": action,
            "target": target,
            "digest": digest,
            "detail": detail,
        }));
    }

    /// Most recent entries of a given kind, oldest first.
    pub fn recent_where(&self, kind: &str, limit: usize) -> Vec<Value> {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let skip = state.recent.len().saturating_sub(limit.max(1));
        state
            .recent
            .iter()
            .skip(skip)
            .filter(|entry| entry["kind"].as_str() == Some(kind))
            .cloned()
            .collect()
    }

    /// Most recent entries, oldest first.
    pub fn recent(&self, limit: usize) -> Vec<Value> {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let skip = state.recent.len().saturating_sub(limit.max(1));
        state.recent.iter().skip(skip).cloned().collect()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.recent.len())
            .unwrap_or(0)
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
        match self.state.lock() {
            Ok(state) => json!({
                "durable": self.is_durable(),
                "path": self.path.as_ref().map(|path| path.display().to_string()),
                "capacity": self.capacity,
                "buffered": state.recent.len(),
                "written": self.written(),
                "write_errors": self.write_errors(),
                "sequence": state.seq,
                "hash": state.hash,
                "hash_algorithm": "sha256",
            }),
            Err(_) => json!({"durable": self.is_durable(), "hash_algorithm": "sha256"}),
        }
    }

    /// Verify the chain. With a file configured, the whole file is checked;
    /// otherwise the in-memory ring is checked.
    pub fn verify(&self) -> VerifyReport {
        match &self.path {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(text) => verify_entries(
                    text.lines()
                        .filter_map(|line| serde_json::from_str::<Value>(line).ok()),
                    "file",
                ),
                Err(error) => VerifyReport {
                    ok: false,
                    source: "file".into(),
                    checked: 0,
                    first_break: None,
                    reason: Some(format!("cannot read trail: {error}")),
                },
            },
            None => {
                let state = self
                    .state
                    .lock()
                    .map(|state| state.recent.clone())
                    .unwrap_or_default();
                verify_entries(state.into_iter(), "memory")
            }
        }
    }

    fn write_line(&self, entry: &Value) {
        let mut guard = match self.writer.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(writer) = guard.as_mut() else {
            return;
        };
        match serde_json::to_vec(entry) {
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
}

/// JSON maps are `BTreeMap`s in this build, so key order is deterministic. The
/// `hash` field is excluded so verification can recompute the same bytes.
fn canonical(entry: &Value) -> String {
    let mut entry = entry.clone();
    if let Value::Object(map) = &mut entry {
        map.remove("hash");
    }
    entry.to_string()
}

fn chain_hash(seq: u64, previous: &str, canonical: &str) -> String {
    let input = format!("{seq}:{previous}:{canonical}");
    digest::digest(&digest::SHA256, input.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn verify_entries(entries: impl Iterator<Item = Value>, source: &str) -> VerifyReport {
    let mut previous = String::new();
    let mut checked = 0u64;
    for (expected_seq, entry) in (1u64..).zip(entries) {
        let seq = entry["seq"].as_u64();
        let prev = entry["prev"].as_str().unwrap_or_default();
        let hash = entry["hash"].as_str().unwrap_or_default();
        let recomputed = chain_hash(expected_seq, &previous, &canonical(&entry));
        if seq != Some(expected_seq) || prev != previous || hash != recomputed {
            return VerifyReport {
                ok: false,
                source: source.into(),
                checked,
                first_break: seq,
                reason: Some("sequence, previous hash, or entry hash mismatch".into()),
            };
        }
        previous = hash.to_string();
        checked += 1;
    }
    VerifyReport {
        ok: true,
        source: source.into(),
        checked,
        first_break: None,
        reason: None,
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
            trail.record(json!({"kind": "decision", "n": i}));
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
    fn entries_form_a_hash_chain() {
        let trail = AuditTrail::new(None, 10).unwrap();
        trail.record(json!({"kind": "decision", "decision": "allow"}));
        trail.record(json!({"kind": "change", "action": "golden.install"}));

        let entries = trail.recent(10);
        assert_eq!(entries[0]["seq"], 1);
        assert_eq!(entries[0]["prev"], "");
        assert_eq!(entries[1]["seq"], 2);
        assert_eq!(entries[1]["prev"], entries[0]["hash"]);
        assert_eq!(entries[0]["hash"].as_str().unwrap().len(), 64, "sha256");
        assert_ne!(entries[0]["hash"], entries[1]["hash"]);

        let report = trail.verify();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.checked, 2);
        assert_eq!(report.source, "memory");
    }

    #[test]
    fn editing_an_entry_breaks_the_chain() {
        let trail = AuditTrail::new(None, 10).unwrap();
        for i in 0..4 {
            trail.record(json!({"kind": "decision", "n": i}));
        }
        let mut state = trail.state.lock().unwrap();
        state.recent[2]["decision"] = json!("rewritten by an attacker");
        drop(state);

        let report = trail.verify();
        assert!(!report.ok);
        assert_eq!(report.first_break, Some(3), "break is located precisely");
        assert_eq!(report.checked, 2, "entries before the edit still verify");
    }

    #[test]
    fn deleting_a_middle_entry_breaks_the_chain() {
        let trail = AuditTrail::new(None, 10).unwrap();
        for i in 0..4 {
            trail.record(json!({"kind": "decision", "n": i}));
        }
        trail.state.lock().unwrap().recent.remove(1);
        let report = trail.verify();
        assert!(!report.ok);
        // The verifier reports the sequence of the first entry that does not
        // match, which is seq 3 (the old seq 2 is simply gone).
        assert_eq!(report.first_break, Some(3));
    }

    #[test]
    fn durable_trail_appends_jsonl_and_verifies() {
        let path = temp_path("append");
        {
            let trail = AuditTrail::new(Some(path.to_str().unwrap()), 10).unwrap();
            assert!(trail.is_durable());
            trail.record(json!({"kind": "decision", "decision": "allow"}));
            trail.record_change(
                json!({"principal": "human:alice", "authenticated": true}),
                "golden.install",
                "dataset:demo-v1",
                Some("a1b2c3d4"),
                json!({"cases": 12}),
            );
            assert_eq!(trail.written(), 2);
            assert_eq!(trail.write_errors(), 0);
            let report = trail.verify();
            assert!(report.ok, "{report:?}");
            assert_eq!(report.source, "file");
        }

        let mut text = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "one line per entry");
        for line in &lines {
            serde_json::from_str::<Value>(line).unwrap();
        }
        assert!(lines[0].contains("\"allow\""));
        assert!(lines[1].contains("\"golden.install\""));

        // A second process (or restart) must append, not truncate, and the
        // chain must still be continuous across the restart.
        let trail = AuditTrail::new(Some(path.to_str().unwrap()), 10).unwrap();
        assert_eq!(trail.status()["sequence"], 2, "resume from the file tail");
        trail.record(json!({"kind": "decision", "decision": "deny"}));
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 3);
        assert!(trail.verify().ok, "chain survives a restart");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn change_entries_can_be_read_separately() {
        let trail = AuditTrail::new(None, 10).unwrap();
        trail.record(json!({"kind": "decision", "decision": "allow"}));
        trail.record_change(
            json!({"principal": "human:alice"}),
            "cache.pin",
            "model:gpt-4o-mini",
            None,
            json!({}),
        );
        trail.record(json!({"kind": "decision", "decision": "deny"}));
        let changes = trail.recent_where("change", 10);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0]["action"], "cache.pin");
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
        trail.record(json!({"kind": "decision"}));
        assert_eq!(trail.len(), 1);
    }

    #[test]
    fn status_reports_the_chain_tip_without_leaking_entries() {
        let trail = AuditTrail::new(None, 7).unwrap();
        trail.record(json!({"kind": "decision", "secret": "do-not-leak"}));
        let status = trail.status();
        assert_eq!(status["durable"], false);
        assert_eq!(status["capacity"], 7);
        assert_eq!(status["buffered"], 1);
        assert_eq!(status["sequence"], 1);
        assert_eq!(status["hash_algorithm"], "sha256");
        assert!(!status.to_string().contains("do-not-leak"));
    }
}
