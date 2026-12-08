//! Real KV compatibility metadata, prefix pinning and invalidation.
//!
//! The simulator uses `kv_family` strings as a proxy for compatibility. This
//! registry records the concrete model/version tuple and lets the router pin a
//! prefix to a model until an explicit invalidation, which is closer to how a
//! serving stack actually manages KV state.

use limen_core::{LimenError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvCompatibility {
    pub model_id: String,
    pub family: String,
    pub version: String,
    #[serde(default)]
    pub prefix_affinity: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KvPin {
    pub prefix_hash: u64,
    pub model_id: String,
    pub version: String,
    #[serde(default = "default_tenant")]
    pub tenant: String,
}

fn default_tenant() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct KvRegistryStats {
    pub models: usize,
    pub pins: usize,
    pub invalidations: u64,
}

#[derive(Debug, Default, Clone)]
pub struct KvRegistry {
    inner: Arc<KvRegistryInner>,
}

#[derive(Debug, Default)]
struct KvRegistryInner {
    models: Mutex<BTreeMap<String, KvCompatibility>>,
    pins: Mutex<BTreeMap<(String, u64), KvPin>>,
    invalidations: AtomicU64,
}

impl KvRegistry {
    pub fn register(&self, compatibility: KvCompatibility) -> Result<()> {
        if compatibility.model_id.is_empty() || compatibility.version.is_empty() {
            return Err(LimenError::InvalidInput(
                "kv compatibility requires model_id and version".into(),
            ));
        }
        if let Ok(mut models) = self.inner.models.lock() {
            models.insert(compatibility.model_id.clone(), compatibility);
        }
        Ok(())
    }

    pub fn version_for(&self, model_id: &str) -> Option<String> {
        self.inner
            .models
            .lock()
            .ok()
            .and_then(|models| models.get(model_id).map(|entry| entry.version.clone()))
    }

    pub fn compatible_models(&self, family: &str, version: &str) -> Vec<String> {
        self.inner
            .models
            .lock()
            .ok()
            .map(|models| {
                models
                    .values()
                    .filter(|entry| entry.family == family && entry.version == version)
                    .map(|entry| entry.model_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Pin a prefix to a known model in the default tenant.
    pub fn pin(&self, prefix_hash: u64, model_id: &str) -> Result<KvPin> {
        self.pin_for(&default_tenant(), prefix_hash, model_id)
    }

    /// Pin a prefix inside a tenant namespace. Repeated pins replace the old entry.
    pub fn pin_for(&self, tenant: &str, prefix_hash: u64, model_id: &str) -> Result<KvPin> {
        let version = self.version_for(model_id).ok_or_else(|| {
            LimenError::NotFound(format!(
                "model `{model_id}` is not registered for KV pinning"
            ))
        })?;
        let pin = KvPin {
            prefix_hash,
            model_id: model_id.to_string(),
            version,
            tenant: tenant.to_string(),
        };
        if let Ok(mut pins) = self.inner.pins.lock() {
            pins.insert((tenant.to_string(), prefix_hash), pin.clone());
        }
        Ok(pin)
    }

    pub fn pinned_model(&self, prefix_hash: u64) -> Option<String> {
        self.pinned_model_for(&default_tenant(), prefix_hash)
    }

    pub fn pinned_model_for(&self, tenant: &str, prefix_hash: u64) -> Option<String> {
        self.inner.pins.lock().ok().and_then(|pins| {
            pins.get(&(tenant.to_string(), prefix_hash))
                .map(|pin| pin.model_id.clone())
        })
    }

    pub fn pin_is_current(&self, prefix_hash: u64) -> bool {
        self.pin_is_current_for(&default_tenant(), prefix_hash)
    }

    pub fn pin_is_current_for(&self, tenant: &str, prefix_hash: u64) -> bool {
        let pins = match self.inner.pins.lock() {
            Ok(pins) => pins,
            Err(_) => return false,
        };
        pins.get(&(tenant.to_string(), prefix_hash))
            .and_then(|pin| self.version_for(&pin.model_id))
            .is_some_and(|version| {
                pins.get(&(tenant.to_string(), prefix_hash))
                    .is_some_and(|pin| pin.version == version)
            })
    }

    /// Invalidate a prefix in the default tenant and return removed pin count.
    pub fn invalidate(&self, prefix_hash: u64) -> usize {
        self.invalidate_for(&default_tenant(), prefix_hash)
    }

    /// Invalidate only this tenant's pin. Cross-tenant pins are untouched.
    pub fn invalidate_for(&self, tenant: &str, prefix_hash: u64) -> usize {
        let removed = self
            .inner
            .pins
            .lock()
            .ok()
            .map(|mut pins| {
                pins.remove(&(tenant.to_string(), prefix_hash))
                    .map(|_| 1)
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        if removed > 0 {
            self.inner.invalidations.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    pub fn stats(&self) -> KvRegistryStats {
        let models = self
            .inner
            .models
            .lock()
            .map(|models| models.len())
            .unwrap_or(0);
        let pins = self.inner.pins.lock().map(|pins| pins.len()).unwrap_or(0);
        KvRegistryStats {
            models,
            pins,
            invalidations: self.inner.invalidations.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> KvRegistry {
        let registry = KvRegistry::default();
        registry
            .register(KvCompatibility {
                model_id: "m1".into(),
                family: "openai".into(),
                version: "v1".into(),
                prefix_affinity: true,
            })
            .unwrap();
        registry
            .register(KvCompatibility {
                model_id: "m2".into(),
                family: "openai".into(),
                version: "v2".into(),
                prefix_affinity: true,
            })
            .unwrap();
        registry
    }

    #[test]
    fn pin_reuse_and_invalidate() {
        let registry = registry();
        let pin = registry.pin(42, "m1").unwrap();
        assert_eq!(pin.version, "v1");
        assert_eq!(registry.pinned_model(42).as_deref(), Some("m1"));
        assert!(registry.pin_is_current(42));
        assert_eq!(registry.invalidate(42), 1);
        assert_eq!(registry.pinned_model(42), None);
        assert_eq!(registry.stats().invalidations, 1);
    }

    #[test]
    fn tenant_pins_are_isolated() {
        let registry = registry();
        registry.pin_for("acme", 123, "m1").unwrap();
        assert_eq!(
            registry.pinned_model_for("acme", 123).as_deref(),
            Some("m1")
        );
        assert_eq!(registry.pinned_model_for("beta", 123), None);
        assert_eq!(registry.invalidate_for("beta", 123), 0);
        assert_eq!(
            registry.pinned_model_for("acme", 123).as_deref(),
            Some("m1")
        );
        assert_eq!(registry.invalidate_for("acme", 123), 1);
        assert_eq!(registry.pinned_model_for("acme", 123), None);
    }

    #[test]
    fn version_change_invalidates_pinned_affinity() {
        let registry = registry();
        registry.pin(7, "m1").unwrap();
        registry
            .register(KvCompatibility {
                model_id: "m1".into(),
                family: "openai".into(),
                version: "v2".into(),
                prefix_affinity: true,
            })
            .unwrap();
        assert!(!registry.pin_is_current(7));
    }

    #[test]
    fn compatible_models_are_filtered_by_family_and_version() {
        let registry = registry();
        assert_eq!(registry.compatible_models("openai", "v1"), vec!["m1"]);
        assert!(registry.compatible_models("anthropic", "v1").is_empty());
    }
}
