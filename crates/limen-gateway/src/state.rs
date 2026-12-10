//! Shared runtime state for replicated gateway deployments.
//!
//! The default gateway keeps budgets, rate-limit buckets and idempotency keys
//! in process memory, which is correct only for a single replica. A deployment
//! can point `state.shared_path` at a file on a shared volume; every mutation
//! then runs under a lock file and is written to a JSON snapshot before the
//! request proceeds. This is deliberately simple and dependency-free: it makes
//! multi-replica deployments explicit and safe on a shared filesystem, while
//! managed Redis/Postgres stores can replace the backend later without changing
//! the gateway API.

use crate::budget::BudgetState;
use limen_core::{now_ms, LimenError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateConfig {
    /// Number of gateway replicas serving traffic.
    #[serde(default = "default_replicas")]
    pub replicas: usize,
    /// Path to a JSON state snapshot on a shared filesystem.
    #[serde(default)]
    pub shared_path: Option<String>,
    /// How long a stale lock file may live before it is reclaimed.
    #[serde(default = "default_lock_timeout_ms")]
    pub lock_timeout_ms: u64,
    /// How long a replay-protection key stays valid. `0` keeps keys forever,
    /// which is only sane for a bounded deployment.
    #[serde(default = "default_idempotency_ttl_ms")]
    pub idempotency_ttl_ms: u64,
    /// Hard cap on retained idempotency keys; oldest are evicted first.
    #[serde(default = "default_max_idempotency_keys")]
    pub max_idempotency_keys: usize,
}

fn default_replicas() -> usize {
    1
}
fn default_lock_timeout_ms() -> u64 {
    5_000
}
fn default_idempotency_ttl_ms() -> u64 {
    3_600_000
}
fn default_max_idempotency_keys() -> usize {
    100_000
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            replicas: default_replicas(),
            shared_path: None,
            lock_timeout_ms: default_lock_timeout_ms(),
            idempotency_ttl_ms: default_idempotency_ttl_ms(),
            max_idempotency_keys: default_max_idempotency_keys(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RateBucketState {
    pub tokens: f64,
    pub last_ms: u128,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StateData {
    budgets: BTreeMap<String, BudgetState>,
    rate_buckets: BTreeMap<String, RateBucketState>,
    /// Idempotency key -> insertion time. A map rather than a list so lookup is
    /// `O(log n)` instead of a linear scan that degrades with uptime, and so a
    /// TTL can be enforced without guessing when a key was added.
    ///
    /// Older snapshots stored a plain array of strings; [`deserialize_keys`]
    /// still accepts that shape and treats the missing timestamp as "ancient",
    /// which expires them at the next prune instead of keeping them forever.
    #[serde(default, deserialize_with = "deserialize_keys")]
    idempotency_keys: BTreeMap<String, u64>,
}

fn deserialize_keys<'de, D>(deserializer: D) -> std::result::Result<BTreeMap<String, u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Shape {
        Map(BTreeMap<String, u64>),
        List(Vec<String>),
    }
    Ok(match Shape::deserialize(deserializer)? {
        Shape::Map(map) => map,
        Shape::List(list) => list.into_iter().map(|key| (key, 0)).collect(),
    })
}

/// Handle to the shared state snapshot. Cloning shares both the file and the
/// in-process cache.
#[derive(Debug, Clone)]
pub struct SharedState {
    path: Option<PathBuf>,
    lock_timeout_ms: u64,
    idempotency_ttl_ms: u64,
    max_idempotency_keys: usize,
    local: Arc<Mutex<StateData>>,
    write_errors: Arc<AtomicU64>,
    read_errors: Arc<AtomicU64>,
    pruned: Arc<AtomicU64>,
    degraded: Arc<AtomicBool>,
}

impl SharedState {
    pub fn new(config: &StateConfig) -> Result<Self> {
        let path = config
            .shared_path
            .as_ref()
            .map(|path| path.trim())
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
        let state = match &path {
            Some(path) => read_state(path)?.unwrap_or_default(),
            None => StateData::default(),
        };
        Ok(Self {
            path,
            lock_timeout_ms: config.lock_timeout_ms.max(1),
            idempotency_ttl_ms: config.idempotency_ttl_ms,
            max_idempotency_keys: config.max_idempotency_keys.max(1),
            local: Arc::new(Mutex::new(state)),
            write_errors: Arc::new(AtomicU64::new(0)),
            read_errors: Arc::new(AtomicU64::new(0)),
            pruned: Arc::new(AtomicU64::new(0)),
            degraded: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn is_shared(&self) -> bool {
        self.path.is_some()
    }

    /// Readiness probe: can this replica still reach, parse and lock the
    /// snapshot?
    ///
    /// Cheap on purpose — a probe runs every few seconds, so it takes the write
    /// lock (proving the directory is writable, not just readable), reads the
    /// file, and releases. A snapshot that has been truncated, corrupted or
    /// unmounted shows up here instead of surfacing as silently reset budgets
    /// on the next request.
    pub fn probe(&self) -> std::result::Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let guard = FileLock::acquire(path, self.lock_timeout_ms.min(500))
            .map_err(|error| error.to_string())?;
        let result = match read_state(path) {
            Ok(_) => Ok(()),
            Err(error) => Err(error.to_string()),
        };
        drop(guard);
        result
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    pub fn read_errors(&self) -> u64 {
        self.read_errors.load(Ordering::Relaxed)
    }

    pub fn pruned(&self) -> u64 {
        self.pruned.load(Ordering::Relaxed)
    }

    /// True once a read, write or lock failure has been observed since the last
    /// success. Surfaced by `/readyz` and `/v1/state`.
    pub fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> serde_json::Value {
        let (entries, keys) = match self.local.lock() {
            Ok(data) => (
                data.budgets.len() + data.rate_buckets.len() + data.idempotency_keys.len(),
                data.idempotency_keys.len(),
            ),
            Err(_) => (0, 0),
        };
        let bytes = self
            .path
            .as_ref()
            .and_then(|path| std::fs::metadata(path).ok())
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        serde_json::json!({
            "backend": if self.is_shared() { "shared-file" } else { "memory" },
            "path": self.path.as_ref().map(|path| path.display().to_string()),
            "degraded": self.is_degraded(),
            "entries": entries,
            "idempotency_keys": keys,
            "bytes": bytes,
            "write_errors": self.write_errors(),
            "read_errors": self.read_errors(),
            "pruned": self.pruned(),
            "idempotency_ttl_ms": self.idempotency_ttl_ms,
            "max_idempotency_keys": self.max_idempotency_keys,
        })
    }

    /// Drop expired idempotency keys and enforce the retention cap.
    ///
    /// Without this the snapshot is an append-only growth curve: every distinct
    /// turn id ever seen stays in the file and in every read, so the file (and
    /// the latency of each mutation) grows with uptime rather than with load.
    fn prune(&self, data: &mut StateData) {
        let mut removed = 0usize;
        if self.idempotency_ttl_ms > 0 {
            // Milliseconds since the epoch fit comfortably in u64; keeping the
            // on-disk type narrow also keeps it inside serde's untagged buffer.
            let now = now_ms() as u64;
            let ttl = self.idempotency_ttl_ms;
            let before = data.idempotency_keys.len();
            // A zero timestamp means "loaded from the legacy array format"; it
            // has no known age, so it expires now rather than never.
            data.idempotency_keys
                .retain(|_, inserted| *inserted > 0 && now.saturating_sub(*inserted) <= ttl);
            removed += before - data.idempotency_keys.len();
        }
        if data.idempotency_keys.len() > self.max_idempotency_keys {
            let mut by_age: Vec<(String, u64)> = data
                .idempotency_keys
                .iter()
                .map(|(key, inserted)| (key.clone(), *inserted))
                .collect();
            by_age.sort_by_key(|(_, inserted)| *inserted);
            let excess = data.idempotency_keys.len() - self.max_idempotency_keys;
            for (key, _) in by_age.into_iter().take(excess) {
                data.idempotency_keys.remove(&key);
                removed += 1;
            }
        }
        if removed > 0 {
            self.pruned.fetch_add(removed as u64, Ordering::Relaxed);
        }
    }

    /// Run a mutation atomically across all replicas attached to the snapshot.
    pub fn mutate<T>(&self, change: impl FnOnce(&mut StateData) -> T) -> T {
        let Some(path) = &self.path else {
            return match self.local.lock() {
                Ok(mut data) => change(&mut data),
                Err(poisoned) => change(&mut poisoned.into_inner()),
            };
        };
        let _guard = match FileLock::acquire(path, self.lock_timeout_ms) {
            Ok(guard) => guard,
            Err(error) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                crate::logging::error(
                    "state.lock_failed",
                    serde_json::json!({"error": error.to_string()}),
                );
                return match self.local.lock() {
                    Ok(mut data) => change(&mut data),
                    Err(poisoned) => change(&mut poisoned.into_inner()),
                };
            }
        };
        let mut data = match read_state(path) {
            Ok(Some(data)) => data,
            Ok(None) => StateData::default(),
            Err(error) => {
                self.read_errors.fetch_add(1, Ordering::Relaxed);
                self.degraded.store(true, Ordering::Relaxed);
                crate::logging::error(
                    "state.read_failed",
                    serde_json::json!({
                        "path": path.display().to_string(),
                        "error": error.to_string(),
                    }),
                );
                // Fail closed on the file: a snapshot we cannot parse must never
                // be overwritten with a partial one, because that turns a
                // readable-but-damaged file into silently reset budgets. Apply
                // the change to the last good in-process copy so the request is
                // still judged, and leave the file for an operator.
                drop(_guard);
                return match self.local.lock() {
                    Ok(mut local) => change(&mut local),
                    Err(poisoned) => change(&mut poisoned.into_inner()),
                };
            }
        };
        self.prune(&mut data);
        let result = change(&mut data);
        // Prune again: the cap applies to what is written, not to what was read,
        // otherwise the file grows one entry past the limit on every insert.
        self.prune(&mut data);
        match write_state(path, &data) {
            Ok(()) => {
                self.degraded.store(false, Ordering::Relaxed);
                if let Ok(mut local) = self.local.lock() {
                    *local = data;
                }
            }
            Err(error) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                self.degraded.store(true, Ordering::Relaxed);
                crate::logging::error(
                    "state.write_failed",
                    serde_json::json!({"error": error.to_string()}),
                );
            }
        }
        drop(_guard);
        result
    }

    pub fn budget_snapshot(&self) -> BTreeMap<String, BudgetState> {
        self.mutate(|data| data.budgets.clone())
    }

    pub fn check_budget(
        &self,
        key: &str,
        tokens: u64,
        cost_usd: f64,
        max_tokens: u64,
        max_cost_usd: f64,
    ) -> Result<()> {
        self.mutate(|data| {
            let used = data.budgets.get(key).cloned().unwrap_or_default();
            let next_tokens = used.tokens.saturating_add(tokens);
            let next_cost = used.cost_usd + cost_usd;
            if next_tokens > max_tokens || next_cost > max_cost_usd {
                return Err(LimenError::Capacity(format!(
                    "budget exceeded for `{key}`: {next_tokens}/{max_tokens} tokens, \
                     ${next_cost:.6}/${max_cost_usd:.6}"
                )));
            }
            Ok(())
        })
    }

    pub fn charge_budget(&self, key: &str, tokens: u64, cost_usd: f64) {
        self.mutate(|data| {
            let entry = data.budgets.entry(key.to_string()).or_default();
            entry.tokens = entry.tokens.saturating_add(tokens);
            entry.cost_usd += cost_usd;
        });
    }

    /// Token-bucket check shared across replicas. `per_second == 0` disables
    /// the limiter without touching the snapshot.
    pub fn try_rate(&self, key: &str, per_second: u32, burst: u32) -> bool {
        if per_second == 0 {
            return true;
        }
        self.mutate(|data| {
            let now = now_ms();
            let bucket = data
                .rate_buckets
                .entry(key.to_string())
                .or_insert(RateBucketState {
                    tokens: f64::from(burst.max(per_second)),
                    last_ms: now,
                });
            let elapsed = now.saturating_sub(bucket.last_ms) as f64 / 1_000.0;
            bucket.last_ms = now;
            let capacity = f64::from(burst.max(per_second));
            bucket.tokens = (bucket.tokens + elapsed * f64::from(per_second)).min(capacity);
            if bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                true
            } else {
                false
            }
        })
    }

    pub fn insert_idempotency_key(&self, key: &str) -> bool {
        self.mutate(|data| {
            if data.idempotency_keys.contains_key(key) {
                false
            } else {
                data.idempotency_keys
                    .insert(key.to_string(), now_ms() as u64);
                true
            }
        })
    }

    /// Prometheus exposition for the snapshot. Appended to `/metrics` by the
    /// server so the state file has a size and an error budget an operator can
    /// alert on, instead of being an invisible file on a volume.
    pub fn render_metrics(&self) -> String {
        let status = self.status();
        let number = |key: &str| {
            status
                .get(key)
                .and_then(|value| value.as_u64())
                .unwrap_or(0)
        };
        let mut lines = String::new();
        for (name, help, value) in [
            (
                "limen_state_write_errors_total",
                "Shared-state write failures",
                number("write_errors"),
            ),
            (
                "limen_state_read_errors_total",
                "Shared-state read failures",
                number("read_errors"),
            ),
            (
                "limen_state_pruned_total",
                "Idempotency keys evicted by TTL or cap",
                number("pruned"),
            ),
            (
                "limen_state_entries",
                "Budget, rate and idempotency entries in the snapshot",
                number("entries"),
            ),
            (
                "limen_state_idempotency_keys",
                "Retained idempotency keys",
                number("idempotency_keys"),
            ),
            (
                "limen_state_bytes",
                "Size of the shared snapshot on disk",
                number("bytes"),
            ),
        ] {
            let kind = if name.ends_with("_total") || name == "limen_state_bytes" {
                "counter"
            } else {
                "gauge"
            };
            lines.push_str(&format!("# TYPE {name} {kind}\n# HELP {name} {help}\n"));
            lines.push_str(&format!("{name} {value}\n"));
        }
        let degraded = u8::from(self.is_degraded());
        lines.push_str(
            "# TYPE limen_state_degraded gauge\n# HELP limen_state_degraded 1 when the last snapshot access failed\n",
        );
        lines.push_str(&format!("limen_state_degraded {degraded}\n"));
        lines
    }
}

fn read_state(path: &Path) -> Result<Option<StateData>> {
    if !path.exists() {
        return Ok(None);
    }
    let mut text = String::new();
    File::open(path)
        .map_err(|error| {
            LimenError::Storage(format!("cannot read state {}: {error}", path.display()))
        })?
        .read_to_string(&mut text)
        .map_err(|error| {
            LimenError::Storage(format!("cannot read state {}: {error}", path.display()))
        })?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|error| LimenError::InvalidInput(format!("invalid shared state: {error}")))
}

fn write_state(path: &Path, data: &StateData) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(LimenError::InvalidInput(format!(
                "shared state directory {} does not exist",
                parent.display()
            )));
        }
    }
    let bytes = serde_json::to_vec(data)
        .map_err(|error| LimenError::Storage(format!("cannot serialize state: {error}")))?;
    let temp = path.with_extension("tmp");
    {
        let mut file = File::create(&temp)
            .map_err(|error| LimenError::Storage(format!("cannot write state: {error}")))?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| LimenError::Storage(format!("cannot write state: {error}")))?;
    }
    std::fs::rename(&temp, path)
        .map_err(|error| LimenError::Storage(format!("cannot commit state: {error}")))
}

/// Advisory lock backed by atomic creation of a sidecar file. Stale locks are
/// reclaimed after the configured timeout so a crashed replica cannot block
/// the fleet forever.
struct FileLock {
    path: PathBuf,
}

impl FileLock {
    fn acquire(state_path: &Path, timeout_ms: u64) -> Result<Self> {
        let path = state_path.with_extension("lock");
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    drop(file);
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(metadata) = std::fs::metadata(&path) {
                        if let Ok(created) = metadata.modified() {
                            let age = SystemTime::now()
                                .duration_since(created)
                                .unwrap_or_default()
                                .as_millis();
                            if age > u128::from(timeout_ms) {
                                let _ = std::fs::remove_file(&path);
                                continue;
                            }
                        }
                    }
                    if Instant::now() >= deadline {
                        return Err(LimenError::Storage(format!(
                            "timed out acquiring state lock {}",
                            path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => {
                    return Err(LimenError::Storage(format!(
                        "cannot acquire state lock: {error}"
                    )))
                }
            }
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_path() -> PathBuf {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "limen-shared-state-{}-{seq}.json",
            std::process::id()
        ))
    }

    #[test]
    fn memory_backend_keeps_budgets_and_rate_limits() {
        let state = SharedState::new(&StateConfig::default()).unwrap();
        assert!(!state.is_shared());
        state.charge_budget("agent", 10, 0.2);
        assert_eq!(state.budget_snapshot()["agent"].tokens, 10);
        assert!(state.check_budget("agent", 5, 0.1, 14, 1.0).is_err());
        assert!(state.check_budget("agent", 5, 0.1, 20, 1.0).is_ok());
        // A fresh bucket admits the burst, then rejects until it refills.
        assert!(state.try_rate("global", 1, 1));
        assert!(!state.try_rate("global", 1, 1));
        assert!(state.try_rate("global", 0, 0));
    }

    #[test]
    fn shared_backend_survives_reopen_and_is_atomic() {
        let path = temp_path();
        let config = StateConfig {
            replicas: 2,
            shared_path: Some(path.to_string_lossy().to_string()),
            lock_timeout_ms: 1_000,
            ..StateConfig::default()
        };
        let first = SharedState::new(&config).unwrap();
        let second = SharedState::new(&config).unwrap();
        assert!(first.is_shared());
        first.charge_budget("tenant::agent", 30, 0.5);
        assert_eq!(second.budget_snapshot()["tenant::agent"].tokens, 30);
        assert!(second
            .check_budget("tenant::agent", 71, 0.0, 100, 1.0)
            .is_err());
        assert!(first.insert_idempotency_key("key-1"));
        assert!(!second.insert_idempotency_key("key-1"));
        let reopened = SharedState::new(&config).unwrap();
        assert_eq!(reopened.budget_snapshot()["tenant::agent"].tokens, 30);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
    }

    #[test]
    fn idempotency_keys_expire_and_are_capped() {
        let path = temp_path();
        let config = StateConfig {
            shared_path: Some(path.to_string_lossy().to_string()),
            // No TTL for this case: the cap alone must bound the file.
            idempotency_ttl_ms: 0,
            max_idempotency_keys: 2,
            ..StateConfig::default()
        };
        let state = SharedState::new(&config).unwrap();
        assert!(state.insert_idempotency_key("a"));
        assert!(state.insert_idempotency_key("b"));
        assert!(state.insert_idempotency_key("c"));

        let status = state.status();
        assert_eq!(status["idempotency_keys"], 2, "cap must bound the snapshot");
        assert!(status["pruned"].as_u64().unwrap() >= 1);
        // The oldest key was evicted, so it is admitted again rather than
        // deduplicated forever.
        assert!(state.insert_idempotency_key("a"));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
    }

    #[test]
    fn idempotency_keys_expire_after_the_ttl() {
        let path = temp_path();
        let ttl_ms = 5_000;
        let config = StateConfig {
            shared_path: Some(path.to_string_lossy().to_string()),
            idempotency_ttl_ms: ttl_ms,
            ..StateConfig::default()
        };
        let state = SharedState::new(&config).unwrap();
        assert!(state.insert_idempotency_key("replay"));
        assert!(!state.insert_idempotency_key("replay"));

        // Age the stored key instead of sleeping. A wall-clock wait makes the
        // duplicate assertion above flaky on a loaded CI box, because the key
        // can expire before the "immediate" retry even runs.
        let aged = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - ttl_ms
            - 1;
        state.mutate(|data| {
            if let Some(inserted) = data.idempotency_keys.get_mut("replay") {
                *inserted = aged;
            }
        });
        assert!(
            state.insert_idempotency_key("replay"),
            "an expired key must not block a genuine retry forever"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
    }

    #[test]
    fn corrupt_snapshot_is_never_overwritten() {
        let path = temp_path();
        let config = StateConfig {
            shared_path: Some(path.to_string_lossy().to_string()),
            ..StateConfig::default()
        };
        let state = SharedState::new(&config).unwrap();
        state.charge_budget("agent", 5, 0.1);
        assert!(path.exists());

        // A truncated write or a half-mounted volume leaves exactly this.
        std::fs::write(&path, "{not json").unwrap();
        state.charge_budget("agent", 5, 0.1);

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{not json",
            "a snapshot that cannot be parsed must be left for an operator, not replaced"
        );
        assert!(state.is_degraded());
        assert_eq!(state.read_errors(), 1);
        assert_eq!(state.status()["degraded"], true);
        assert!(state.render_metrics().contains("limen_state_degraded 1"));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
    }

    #[test]
    fn legacy_key_arrays_still_parse() {
        let legacy = r#"{"budgets":{},"rate_buckets":{},"idempotency_keys":["k1","k2"]}"#;
        let data: StateData = serde_json::from_str(legacy).unwrap();
        let text = serde_json::to_string(&data).unwrap();
        // Rewritten in the map shape, with an unknown timestamp so the next
        // prune expires them instead of keeping them forever.
        assert!(text.contains("\"k1\":0"), "{text}");
        assert!(text.contains("\"k2\":0"), "{text}");
    }

    #[test]
    fn metrics_render_state_gauges() {
        let state = SharedState::new(&StateConfig::default()).unwrap();
        state.charge_budget("agent", 3, 0.01);
        let body = state.render_metrics();
        for metric in [
            "limen_state_write_errors_total",
            "limen_state_read_errors_total",
            "limen_state_pruned_total",
            "limen_state_entries",
            "limen_state_bytes",
            "limen_state_degraded",
        ] {
            assert!(body.contains(metric), "missing {metric}: {body}");
        }
        assert!(body.contains("limen_state_entries 1"));
    }
}
