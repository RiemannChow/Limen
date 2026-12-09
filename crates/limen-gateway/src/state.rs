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
use std::sync::atomic::{AtomicU64, Ordering};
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
}

fn default_replicas() -> usize {
    1
}
fn default_lock_timeout_ms() -> u64 {
    5_000
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            replicas: default_replicas(),
            shared_path: None,
            lock_timeout_ms: default_lock_timeout_ms(),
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
    idempotency_keys: Vec<String>,
}

/// Handle to the shared state snapshot. Cloning shares both the file and the
/// in-process cache.
#[derive(Debug, Clone)]
pub struct SharedState {
    path: Option<PathBuf>,
    lock_timeout_ms: u64,
    local: Arc<Mutex<StateData>>,
    write_errors: Arc<AtomicU64>,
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
            local: Arc::new(Mutex::new(state)),
            write_errors: Arc::new(AtomicU64::new(0)),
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

    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "backend": if self.is_shared() { "shared-file" } else { "memory" },
            "path": self.path.as_ref().map(|path| path.display().to_string()),
            "write_errors": self.write_errors(),
        })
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
        let mut data = read_state(path).ok().flatten().unwrap_or_default();
        let result = change(&mut data);
        match write_state(path, &data) {
            Ok(()) => {
                if let Ok(mut local) = self.local.lock() {
                    *local = data;
                }
            }
            Err(error) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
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
            if data.idempotency_keys.iter().any(|existing| existing == key) {
                false
            } else {
                data.idempotency_keys.push(key.to_string());
                true
            }
        })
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
}
