//! Models, cache entries and the bounded KV cache store.

use limen_core::{LimenError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Approximate device bytes per cached token (fp16 KV, typical hidden size).
pub const KV_BYTES_PER_TOKEN: u64 = 512;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelSpec {
    pub id: String,
    pub provider: String,
    /// Caches are directly reusable inside a family and migrable across families.
    pub kv_family: String,
    pub input_price_per_mtok: f64,
    pub output_price_per_mtok: f64,
    /// Base time to first token in milliseconds.
    pub ttft_base_ms: f64,
    /// Prefill throughput in tokens per second.
    pub prefill_tps: f64,
    pub max_context: u64,
    #[serde(default)]
    pub quality: f64,
}

impl ModelSpec {
    pub fn demo_models() -> Vec<ModelSpec> {
        vec![
            ModelSpec {
                id: "gpt-4o-mini".into(),
                provider: "openai".into(),
                kv_family: "openai".into(),
                input_price_per_mtok: 0.15,
                output_price_per_mtok: 0.60,
                ttft_base_ms: 120.0,
                prefill_tps: 12_000.0,
                max_context: 128_000,
                quality: 0.72,
            },
            ModelSpec {
                id: "gpt-4o".into(),
                provider: "openai".into(),
                kv_family: "openai".into(),
                input_price_per_mtok: 2.50,
                output_price_per_mtok: 10.0,
                ttft_base_ms: 180.0,
                prefill_tps: 8_000.0,
                max_context: 128_000,
                quality: 0.93,
            },
            ModelSpec {
                id: "claude-haiku".into(),
                provider: "anthropic".into(),
                kv_family: "anthropic".into(),
                input_price_per_mtok: 0.25,
                output_price_per_mtok: 1.25,
                ttft_base_ms: 200.0,
                prefill_tps: 9_000.0,
                max_context: 200_000,
                quality: 0.76,
            },
            ModelSpec {
                id: "qwen-plus".into(),
                provider: "alibaba".into(),
                kv_family: "qwen".into(),
                input_price_per_mtok: 0.40,
                output_price_per_mtok: 1.20,
                ttft_base_ms: 90.0,
                prefill_tps: 15_000.0,
                max_context: 128_000,
                quality: 0.78,
            },
        ]
    }

    /// Cost of prefilling `tokens` on this model.
    pub fn prefill_ms(&self, tokens: u64) -> f64 {
        tokens as f64 / self.prefill_tps * 1000.0
    }

    /// Input cost in USD for `tokens` billable tokens.
    pub fn input_cost(&self, tokens: u64) -> f64 {
        tokens as f64 / 1_000_000.0 * self.input_price_per_mtok
    }

    /// Output cost in USD.
    pub fn output_cost(&self, tokens: u64) -> f64 {
        tokens as f64 / 1_000_000.0 * self.output_price_per_mtok
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub key: u64,
    pub model_id: String,
    pub kv_family: String,
    pub tokens: u64,
    pub bytes: u64,
    pub last_used_ms: u128,
    pub hits: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: usize,
    pub bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

#[derive(Clone)]
pub struct CacheStore {
    entries: Arc<Mutex<Vec<CacheEntry>>>,
    capacity_bytes: u64,
    ttl_ms: u128,
    hits: Arc<AtomicU64>,
    misses: Arc<AtomicU64>,
    evictions: Arc<AtomicU64>,
}

impl CacheStore {
    pub fn new(capacity_bytes: u64, ttl_ms: u128) -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
            capacity_bytes,
            ttl_ms,
            hits: Arc::new(AtomicU64::new(0)),
            misses: Arc::new(AtomicU64::new(0)),
            evictions: Arc::new(AtomicU64::new(0)),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Vec<CacheEntry>>> {
        self.entries
            .lock()
            .map_err(|_| LimenError::Storage("cache lock poisoned".into()))
    }

    /// Find a live entry without affecting hit/miss counters.
    pub fn peek(&self, key: u64, families: &BTreeSet<String>, now: u128) -> Option<CacheEntry> {
        let entries = self.lock().ok()?;
        entries
            .iter()
            .filter(|entry| entry.key == key && families.contains(&entry.kv_family))
            .filter(|entry| now.saturating_sub(entry.last_used_ms) <= self.ttl_ms)
            .max_by_key(|entry| (entry.tokens, entry.last_used_ms))
            .cloned()
    }

    /// Find a live entry for a prefix key in any of the compatible families.
    pub fn lookup(&self, key: u64, families: &BTreeSet<String>, now: u128) -> Option<CacheEntry> {
        let found = self.peek(key, families, now);
        if found.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    pub fn touch(&self, key: u64, model_id: &str, now: u128) {
        if let Ok(mut entries) = self.entries.lock() {
            if let Some(entry) = entries
                .iter_mut()
                .find(|entry| entry.key == key && entry.model_id == model_id)
            {
                entry.last_used_ms = now;
                entry.hits += 1;
            }
        }
    }

    pub fn insert(&self, entry: CacheEntry) -> Result<()> {
        let mut entries = self.lock()?;
        let bytes = entry.bytes.max(KV_BYTES_PER_TOKEN);
        let needed = if bytes > self.capacity_bytes {
            self.capacity_bytes
        } else {
            bytes
        };
        entries.retain(|e| !(e.key == entry.key && e.model_id == entry.model_id));
        let mut current: u64 = entries.iter().map(|e| e.bytes).sum();
        while current + needed > self.capacity_bytes && !entries.is_empty() {
            let victim = entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used_ms)
                .map(|(index, _)| index);
            if let Some(index) = victim {
                current = current.saturating_sub(entries[index].bytes);
                entries.remove(index);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        if needed <= self.capacity_bytes {
            entries.push(CacheEntry {
                bytes: needed,
                ..entry
            });
        }
        Ok(())
    }

    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
    }

    pub fn stats(&self) -> CacheStats {
        let entries = self.lock().map(|e| e.clone()).unwrap_or_default();
        CacheStats {
            entries: entries.len(),
            bytes: entries.iter().map(|e| e.bytes).sum(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key: u64, bytes: u64, used: u128) -> CacheEntry {
        CacheEntry {
            key,
            model_id: format!("m-{key}"),
            kv_family: "openai".into(),
            tokens: bytes / KV_BYTES_PER_TOKEN,
            bytes,
            last_used_ms: used,
            hits: 0,
        }
    }

    #[test]
    fn lru_eviction_respects_capacity() {
        let store = CacheStore::new(1024 * 10, 10_000);
        store.insert(entry(1, 4096, 100)).unwrap();
        store.insert(entry(2, 4096, 200)).unwrap();
        store.insert(entry(3, 4096, 300)).unwrap();
        let stats = store.stats();
        assert!(stats.bytes <= 10240);
        assert_eq!(stats.evictions, 1);
        assert!(store
            .lookup(1, &BTreeSet::from(["openai".to_string()]), 400)
            .is_none());
        assert!(store
            .lookup(3, &BTreeSet::from(["openai".to_string()]), 400)
            .is_some());
    }

    #[test]
    fn expired_entries_are_not_reused() {
        let store = CacheStore::new(1024 * 1024, 100);
        store.insert(entry(9, 4096, 10)).unwrap();
        let families = BTreeSet::from(["openai".to_string()]);
        assert!(store.lookup(9, &families, 50).is_some());
        assert!(store.lookup(9, &families, 500).is_none());
    }
}
