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

use crate::config::AuditConfig;
use crate::logging;
use limen_core::{now_ms, LimenError, Result};
use ring::digest;
use ring::hmac;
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
    /// Number of HMAC signatures verified when a signing key is configured.
    #[serde(default)]
    pub signatures_checked: u64,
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
    config: AuditConfig,
    signing_key: Option<hmac::Key>,
    sink: Option<ureq::Agent>,
    written: AtomicU64,
    write_errors: AtomicU64,
    sink_writes: AtomicU64,
    sink_errors: AtomicU64,
    anchors: AtomicU64,
    anchor_errors: AtomicU64,
    rotations: AtomicU64,
}

impl AuditTrail {
    /// Open the trail. A configured path that cannot be opened is a startup
    /// error: silently running without the audit file an operator asked for is
    /// worse than refusing to start.
    #[cfg(test)]
    pub fn new(path: Option<&str>, capacity: usize) -> Result<Self> {
        Self::with_config(
            path,
            capacity,
            &AuditConfig {
                log_reads: false,
                ..AuditConfig::default()
            },
        )
    }

    /// Open the trail with compliance settings: rotation, remote sink, signing
    /// and external anchoring.
    pub fn with_config(path: Option<&str>, capacity: usize, config: &AuditConfig) -> Result<Self> {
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
            for file in trail_files(path, config) {
                if let Ok(text) = std::fs::read_to_string(&file) {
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
        }
        let signing_key = config
            .signing_key
            .as_ref()
            .filter(|key| !key.trim().is_empty())
            .map(|key| hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()));
        let needs_agent = config
            .sink_url
            .as_ref()
            .is_some_and(|url| !url.trim().is_empty())
            || config
                .anchor_url
                .as_ref()
                .is_some_and(|url| !url.trim().is_empty());
        let sink = needs_agent.then(|| {
            ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_millis(config.sink_timeout_ms))
                .build()
        });
        if let Some(path) = &path {
            prune_rotated(path, config)?;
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
            config: config.clone(),
            signing_key,
            sink,
            written: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            sink_writes: AtomicU64::new(0),
            sink_errors: AtomicU64::new(0),
            anchors: AtomicU64::new(0),
            anchor_errors: AtomicU64::new(0),
            rotations: AtomicU64::new(0),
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
        if let Some(key) = &self.signing_key {
            let signature = hmac::sign(key, format!("{hash}:{canonical}").as_bytes());
            entry["signature"] = json!(hex_encode(signature.as_ref()));
        }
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

    /// Readiness probe for the durable sink.
    ///
    /// Opens the trail file for append (creating it if it was rotated away) and
    /// checks that its directory still exists. A full disk, an unmounted volume
    /// or a deleted directory is otherwise invisible until the first write
    /// fails, which for an audit trail is exactly the wrong time to find out.
    pub fn probe(&self) -> std::result::Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.is_dir() {
                return Err(format!("audit directory {} is missing", parent.display()));
            }
        }
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map(|_| ())
            .map_err(|error| format!("cannot open audit trail {}: {error}", path.display()))
    }

    pub fn status(&self) -> Value {
        let mut base = match self.state.lock() {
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
        };
        if let Value::Object(map) = &mut base {
            map.insert(
                "sink_writes".into(),
                json!(self.sink_writes.load(Ordering::Relaxed)),
            );
            map.insert(
                "sink_errors".into(),
                json!(self.sink_errors.load(Ordering::Relaxed)),
            );
            map.insert(
                "anchors".into(),
                json!(self.anchors.load(Ordering::Relaxed)),
            );
            map.insert(
                "anchor_errors".into(),
                json!(self.anchor_errors.load(Ordering::Relaxed)),
            );
            map.insert(
                "rotations".into(),
                json!(self.rotations.load(Ordering::Relaxed)),
            );
            map.insert("signed".into(), json!(self.signing_key.is_some()));
            map.insert("log_reads".into(), json!(self.config.log_reads));
        }
        base
    }

    /// Verify the chain. With a file configured, the whole file is checked;
    /// otherwise the in-memory ring is checked.
    pub fn verify(&self) -> VerifyReport {
        match &self.path {
            Some(path) => {
                let mut entries = Vec::new();
                let mut read_error = None;
                for file in trail_files(path, &self.config) {
                    match std::fs::read_to_string(&file) {
                        Ok(text) => entries.extend(
                            text.lines()
                                .filter_map(|line| serde_json::from_str::<Value>(line).ok()),
                        ),
                        Err(error) => {
                            read_error = Some(format!("cannot read {}: {error}", file.display()));
                            break;
                        }
                    }
                }
                match read_error {
                    Some(reason) => VerifyReport {
                        ok: false,
                        source: "file".into(),
                        checked: 0,
                        first_break: None,
                        reason: Some(reason),
                        signatures_checked: 0,
                    },
                    None => {
                        verify_entries_with(entries.into_iter(), "file", self.signing_key.as_ref())
                    }
                }
            }
            None => {
                let state = self
                    .state
                    .lock()
                    .map(|state| state.recent.clone())
                    .unwrap_or_default();
                verify_entries_with(state.into_iter(), "memory", self.signing_key.as_ref())
            }
        }
    }

    fn write_line(&self, entry: &Value) {
        let mut guard = match self.writer.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.needs_rotation() {
            self.rotate(&mut guard);
        }
        let Some(writer) = guard.as_mut() else {
            self.replicate(entry);
            return;
        };
        match serde_json::to_vec(entry) {
            Ok(mut line) => {
                line.push(b'\n');
                match writer.write_all(&line).and_then(|_| writer.flush()) {
                    Ok(()) => {
                        self.written.fetch_add(1, Ordering::Relaxed);
                        self.replicate(entry);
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

    fn needs_rotation(&self) -> bool {
        if self.config.max_bytes == 0 {
            return false;
        }
        self.path
            .as_ref()
            .and_then(|path| std::fs::metadata(path).ok())
            .is_some_and(|metadata| metadata.len() >= self.config.max_bytes)
    }

    /// Rotate the active file to `.1`, `.2`, ... under the writer lock. The
    /// hash chain is not reset: verification reads rotated files in order.
    fn rotate(&self, writer: &mut Option<BufWriter<File>>) {
        let Some(path) = &self.path else {
            return;
        };
        *writer = None;
        for index in (1..self.config.max_files).rev() {
            let from = rotated_path(path, index);
            let to = rotated_path(path, index + 1);
            if from.exists() {
                let _ = std::fs::rename(&from, &to);
            }
        }
        if path.exists() {
            let target = rotated_path(path, 1);
            if let Err(error) = std::fs::rename(path, &target) {
                logging::error("audit.rotate_failed", json!({"error": error.to_string()}));
            } else {
                self.rotations.fetch_add(1, Ordering::Relaxed);
            }
        }
        *writer = open_append(path).ok();
        let _ = prune_rotated(path, &self.config);
    }

    /// Mirror the entry to an append-only HTTP sink and anchor the chain tip
    /// periodically. Both failures are counted for alerting and never fail the
    /// originating request: the local durable trail remains the source of truth.
    fn replicate(&self, entry: &Value) {
        if let (Some(agent), Some(url)) = (&self.sink, &self.config.sink_url) {
            let mut call = agent.post(url);
            if let Some(token) = &self.config.sink_token {
                call = call.set("Authorization", &format!("Bearer {token}"));
            }
            match call.send_string(&entry.to_string()) {
                Ok(_) => {
                    self.sink_writes.fetch_add(1, Ordering::Relaxed);
                }
                Err(error) => {
                    self.sink_errors.fetch_add(1, Ordering::Relaxed);
                    logging::error("audit.sink_failed", json!({"error": error.to_string()}));
                }
            }
        }
        if let (Some(agent), Some(url)) = (&self.sink, &self.config.anchor_url) {
            let seq = entry["seq"].as_u64().unwrap_or(0);
            if seq.is_multiple_of(self.config.anchor_every) {
                let payload = json!({
                    "seq": seq,
                    "hash": entry["hash"],
                    "signature": entry["signature"],
                });
                match agent.post(url).send_string(&payload.to_string()) {
                    Ok(_) => {
                        self.anchors.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => {
                        self.anchor_errors.fetch_add(1, Ordering::Relaxed);
                        logging::error("audit.anchor_failed", json!({"error": error.to_string()}));
                    }
                }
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
        map.remove("signature");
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

fn verify_entries_with(
    entries: impl Iterator<Item = Value>,
    source: &str,
    signing_key: Option<&hmac::Key>,
) -> VerifyReport {
    let mut previous = String::new();
    let mut checked = 0u64;
    let mut signatures_checked = 0u64;
    for (expected_seq, entry) in (1u64..).zip(entries) {
        let seq = entry["seq"].as_u64();
        let prev = entry["prev"].as_str().unwrap_or_default();
        let hash = entry["hash"].as_str().unwrap_or_default();
        let canonical_text = canonical(&entry);
        let recomputed = chain_hash(expected_seq, &previous, &canonical_text);
        if seq != Some(expected_seq) || prev != previous || hash != recomputed {
            return VerifyReport {
                ok: false,
                source: source.into(),
                checked,
                first_break: seq,
                reason: Some("sequence, previous hash, or entry hash mismatch".into()),
                signatures_checked,
            };
        }
        if let Some(key) = signing_key {
            let signature = hmac::sign(key, format!("{hash}:{canonical_text}").as_bytes());
            if entry["signature"].as_str() != Some(hex_encode(signature.as_ref()).as_str()) {
                return VerifyReport {
                    ok: false,
                    source: source.into(),
                    checked,
                    first_break: seq,
                    reason: Some("HMAC signature mismatch".into()),
                    signatures_checked,
                };
            }
            signatures_checked += 1;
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
        signatures_checked,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    PathBuf::from(format!("{}.{index}", path.display()))
}

/// Rotated files, oldest first, followed by the active file.
fn trail_files(path: &Path, config: &AuditConfig) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for index in (1..config.max_files).rev() {
        let candidate = rotated_path(path, index);
        if candidate.exists() {
            files.push(candidate);
        }
    }
    files.push(path.to_path_buf());
    files
}

fn prune_rotated(path: &Path, config: &AuditConfig) -> Result<()> {
    for index in (config.max_files + 1)..=config.max_files.saturating_add(64) {
        let stale = rotated_path(path, index);
        if stale.exists() {
            let _ = std::fs::remove_file(&stale);
        }
    }
    if config.retention_days > 0 {
        let cutoff = now_ms().saturating_sub(u128::from(config.retention_days) * 86_400_000);
        for index in 1..=config.max_files {
            let file = rotated_path(path, index);
            if let Ok(metadata) = std::fs::metadata(&file) {
                let modified = metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|duration| duration.as_millis())
                    .unwrap_or(0);
                if modified < cutoff {
                    let _ = std::fs::remove_file(&file);
                }
            }
        }
    }
    Ok(())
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
    fn signed_trail_detects_signature_tampering() {
        let config = AuditConfig {
            signing_key: Some("production-hmac-key".into()),
            ..AuditConfig::default()
        };
        let trail = AuditTrail::with_config(None, 10, &config).unwrap();
        trail.record(json!({"kind": "decision", "decision": "allow"}));
        let entry = trail.recent(1).remove(0);
        assert_eq!(entry["signature"].as_str().unwrap().len(), 64);
        assert!(trail.verify().ok);
        assert_eq!(trail.verify().signatures_checked, 1);

        let mut state = trail.state.lock().unwrap();
        state.recent[0]["decision"] = json!("rewritten");
        drop(state);
        let report = trail.verify();
        assert!(!report.ok);
        let reason = report.reason.unwrap();
        assert!(
            reason.contains("hash") || reason.contains("signature"),
            "{reason}"
        );
    }

    #[test]
    fn rotation_keeps_the_chain_continuous() {
        let path = temp_path("rotate");
        let config = AuditConfig {
            max_bytes: 1,
            // Keep enough generations for all six entries: rotation drops the
            // oldest file once the cap is reached, so the chain is only fully
            // verifiable while every entry still has a file.
            max_files: 8,
            ..AuditConfig::default()
        };
        {
            let trail = AuditTrail::with_config(Some(path.to_str().unwrap()), 20, &config).unwrap();
            for index in 0..6 {
                trail.record(json!({"kind": "decision", "n": index}));
            }
            assert!(trail.rotations.load(Ordering::Relaxed) >= 5);
            assert!(trail.verify().ok, "chain must survive rotation");
            assert_eq!(trail.verify().checked, 6);
        }
        let reopened = AuditTrail::with_config(Some(path.to_str().unwrap()), 20, &config).unwrap();
        assert_eq!(reopened.status()["sequence"], 6);
        reopened.record(json!({"kind": "decision", "n": 6}));
        assert!(
            reopened.verify().ok,
            "chain must survive restart after rotation"
        );

        for file in trail_files(&path, &config) {
            let _ = std::fs::remove_file(file);
        }
    }

    #[test]
    fn status_exposes_compliance_counters() {
        let config = AuditConfig {
            signing_key: Some("key".into()),
            ..AuditConfig::default()
        };
        let trail = AuditTrail::with_config(None, 10, &config).unwrap();
        let status = trail.status();
        assert_eq!(status["signed"], true);
        assert_eq!(status["log_reads"], true);
        assert_eq!(status["sink_errors"], 0);
        assert_eq!(status["anchor_errors"], 0);
        assert_eq!(status["rotations"], 0);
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
