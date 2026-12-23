//! Joint decision table: model choice x KV cache action.

use crate::compat::KvRegistry;
use crate::model::{CacheEntry, CacheStore, ModelSpec, KV_BYTES_PER_TOKEN};
use limen_core::{LimenModule, Result, RouteDecision};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KvAction {
    Reuse,
    Migrate,
    Compress,
    Recompute,
    Discard,
}

impl KvAction {
    pub fn as_str(self) -> &'static str {
        match self {
            KvAction::Reuse => "reuse",
            KvAction::Migrate => "migrate",
            KvAction::Compress => "compress",
            KvAction::Recompute => "recompute",
            KvAction::Discard => "discard",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRequest {
    pub prefix_hash: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub deadline_ms: u64,
    /// Penalty for missing the latency target, in USD per millisecond.
    #[serde(default = "default_latency_weight")]
    pub latency_weight: f64,
    #[serde(default = "default_tenant")]
    pub tenant: String,
}

fn default_tenant() -> String {
    "default".to_string()
}

fn default_latency_weight() -> f64 {
    0.00002
}

impl Default for RoutingRequest {
    fn default() -> Self {
        Self {
            prefix_hash: 0,
            input_tokens: 2048,
            output_tokens: 512,
            deadline_ms: 4000,
            latency_weight: default_latency_weight(),
            tenant: default_tenant(),
        }
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    model: ModelSpec,
    action: KvAction,
    cached_tokens: u64,
    input_cost: f64,
    output_cost: f64,
    ttft_ms: f64,
    score: f64,
    source: Option<CacheEntry>,
}

pub struct Router {
    models: Vec<ModelSpec>,
    cache: CacheStore,
    registry: Arc<KvRegistry>,
}

impl LimenModule for Router {
    fn name(&self) -> &'static str {
        "limen-cache"
    }
}

impl Router {
    pub fn new(models: Vec<ModelSpec>, cache: CacheStore) -> Self {
        Self::with_registry(models, cache, Arc::new(KvRegistry::default()))
    }

    pub fn with_registry(
        models: Vec<ModelSpec>,
        cache: CacheStore,
        registry: Arc<KvRegistry>,
    ) -> Self {
        Self {
            models,
            cache,
            registry,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(
            ModelSpec::demo_models(),
            CacheStore::new(256 * 1024 * 1024, 300_000),
        )
    }

    pub fn models(&self) -> &[ModelSpec] {
        &self.models
    }

    pub fn cache(&self) -> &CacheStore {
        &self.cache
    }

    pub fn registry(&self) -> &KvRegistry {
        &self.registry
    }

    fn families(&self) -> BTreeSet<String> {
        self.models.iter().map(|m| m.kv_family.clone()).collect()
    }

    /// Pick the best (model, cache action) row of the decision table.
    pub fn decide(&self, request: &RoutingRequest) -> Result<Option<RouteDecision>> {
        self.decide_for_model(request, None)
    }

    /// Restrict candidates before scoring, preserving KV pins and context limits.
    pub fn decide_for_model(
        &self,
        request: &RoutingRequest,
        requested: Option<&str>,
    ) -> Result<Option<RouteDecision>> {
        self.decide_matching(request, |id| requested.is_none_or(|want| want == id))
    }

    /// Exclude unavailable routes before scoring or updating the cache.
    pub fn decide_matching(
        &self,
        request: &RoutingRequest,
        eligible: impl Fn(&str) -> bool,
    ) -> Result<Option<RouteDecision>> {
        let now = limen_core::now_ms();
        let all_families = self.families();
        let pinned = self
            .registry
            .pinned_model_for(&request.tenant, request.prefix_hash)
            .filter(|_| {
                self.registry
                    .pin_is_current_for(&request.tenant, request.prefix_hash)
            });
        let mut candidates: Vec<Candidate> = Vec::new();

        for model in &self.models {
            if !eligible(&model.id) || request.input_tokens > model.max_context {
                continue;
            }
            if let Some(pinned_model) = &pinned {
                if model.id != *pinned_model {
                    continue;
                }
            }
            let exact = self.cache.peek(
                request.prefix_hash,
                &BTreeSet::from([model.kv_family.clone()]),
                now,
            );
            let foreign = self
                .cache
                .peek(request.prefix_hash, &all_families, now)
                .filter(|entry| entry.kv_family != model.kv_family);

            if let Some(entry) = &exact {
                let cached = entry.tokens.min(request.input_tokens);
                candidates.push(self.build_candidate(
                    model,
                    KvAction::Reuse,
                    cached,
                    0.0,
                    Some(entry.clone()),
                    request,
                ));
                let compressed = cached / 2;
                candidates.push(self.build_candidate(
                    model,
                    KvAction::Compress,
                    compressed,
                    35.0,
                    Some(entry.clone()),
                    request,
                ));
            }
            if let Some(entry) = &foreign {
                // Cross-family migration keeps ~70% of the prefix and costs
                // about 60% of a full prefill.
                let migrated = (entry.tokens * 7 / 10).min(request.input_tokens);
                let penalty = model.prefill_ms(entry.tokens) * 0.6;
                candidates.push(self.build_candidate(
                    model,
                    KvAction::Migrate,
                    migrated,
                    penalty,
                    Some(entry.clone()),
                    request,
                ));
            }
            candidates.push(self.build_candidate(
                model,
                KvAction::Recompute,
                0,
                0.0,
                None,
                request,
            ));
        }

        if candidates.is_empty() {
            return Ok(None);
        }

        // Deterministic tie-break keeps decisions reproducible.
        candidates.sort_by(|a, b| {
            a.score
                .partial_cmp(&b.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.model.id.cmp(&b.model.id))
                .then(a.action.as_str().cmp(b.action.as_str()))
        });
        let winner = candidates.first().cloned().expect("candidates not empty");
        // Compare against the cache state *before* this decision warms it,
        // otherwise the baseline would borrow the winner's side effect.
        let baseline = self.baseline_candidate(request);
        self.apply_cache_side_effect(&winner, request, now)?;
        let cost_saving = if baseline.input_cost > 0.0 {
            (baseline.input_cost - winner.input_cost) / baseline.input_cost * 100.0
        } else {
            0.0
        };
        let ttft_speedup = if winner.ttft_ms > 0.0 {
            baseline.ttft_ms / winner.ttft_ms
        } else {
            1.0
        };
        let explanation = format!(
            "{} won: action={}, warm {}/{} prompt tokens, est. input ${:.6}, TTFT {:.0}ms, score ${:.6}; vs cheapest-unit routing ({}) ${:.6}/{:.0}ms => {:+.1}% input cost, {:.2}x TTFT",
            winner.model.id,
            winner.action.as_str(),
            winner.cached_tokens,
            request.input_tokens,
            winner.input_cost,
            winner.ttft_ms,
            winner.score,
            baseline.model.id,
            baseline.input_cost,
            baseline.ttft_ms,
            cost_saving,
            ttft_speedup,
        );

        Ok(Some(RouteDecision {
            model_id: winner.model.id.clone(),
            cache_action: winner.action.as_str().to_string(),
            cached_tokens: winner.cached_tokens,
            estimated_input_cost_usd: winner.input_cost,
            estimated_output_cost_usd: winner.output_cost,
            estimated_ttft_ms: winner.ttft_ms,
            explanation,
        }))
    }

    fn build_candidate(
        &self,
        model: &ModelSpec,
        action: KvAction,
        cached_tokens: u64,
        extra_ms: f64,
        source: Option<CacheEntry>,
        request: &RoutingRequest,
    ) -> Candidate {
        let billable_tokens = request.input_tokens.saturating_sub(cached_tokens);
        let input_cost = model.input_cost(billable_tokens);
        let output_cost = model.output_cost(request.output_tokens);
        let ttft_ms = model.ttft_base_ms + model.prefill_ms(billable_tokens) + extra_ms;
        let overrun = (ttft_ms - request.deadline_ms as f64).max(0.0);
        let score = input_cost + output_cost + request.latency_weight * overrun;
        Candidate {
            model: model.clone(),
            action,
            cached_tokens,
            input_cost,
            output_cost,
            ttft_ms,
            score,
            source,
        }
    }

    /// The architecture this module replaces: choose the cheapest unit price,
    /// then ask the cache whether that particular model has a warm prefix.
    fn baseline_candidate(&self, request: &RoutingRequest) -> Candidate {
        let now = limen_core::now_ms();
        let cheapest = self
            .models
            .iter()
            .filter(|m| request.input_tokens <= m.max_context)
            .min_by(|a, b| {
                a.input_price_per_mtok
                    .partial_cmp(&b.input_price_per_mtok)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        match cheapest {
            Some(model) => {
                let warm = self.cache.peek(
                    request.prefix_hash,
                    &BTreeSet::from([model.kv_family.clone()]),
                    now,
                );
                let cached = warm
                    .as_ref()
                    .map(|entry| entry.tokens.min(request.input_tokens))
                    .unwrap_or(0);
                self.build_candidate(model, KvAction::Recompute, cached, 0.0, warm, request)
            }
            None => Candidate {
                model: ModelSpec {
                    id: "none".into(),
                    provider: "none".into(),
                    kv_family: "none".into(),
                    input_price_per_mtok: 0.0,
                    output_price_per_mtok: 0.0,
                    ttft_base_ms: 0.0,
                    prefill_tps: 1.0,
                    max_context: 0,
                    quality: 0.0,
                },
                action: KvAction::Recompute,
                cached_tokens: 0,
                input_cost: 0.0,
                output_cost: 0.0,
                ttft_ms: 0.0,
                score: 0.0,
                source: None,
            },
        }
    }

    fn apply_cache_side_effect(
        &self,
        winner: &Candidate,
        request: &RoutingRequest,
        now: u128,
    ) -> Result<()> {
        match winner.action {
            KvAction::Reuse => {
                self.cache.touch(request.prefix_hash, &winner.model.id, now);
            }
            KvAction::Migrate | KvAction::Compress | KvAction::Recompute | KvAction::Discard => {
                let source_family = winner
                    .source
                    .as_ref()
                    .map(|entry| entry.kv_family.clone())
                    .unwrap_or_else(|| winner.model.kv_family.clone());
                let _ = source_family;
                self.cache.insert(CacheEntry {
                    key: request.prefix_hash,
                    model_id: winner.model.id.clone(),
                    kv_family: winner.model.kv_family.clone(),
                    tokens: winner.cached_tokens.max(request.input_tokens),
                    bytes: request.input_tokens.saturating_mul(KV_BYTES_PER_TOKEN),
                    last_used_ms: now,
                    hits: 0,
                })?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_cache_changes_the_winning_model() {
        let cache = CacheStore::new(64 * 1024 * 1024, 60_000);
        cache
            .insert(CacheEntry {
                key: 42,
                model_id: "qwen-plus".into(),
                kv_family: "qwen".into(),
                tokens: 4000,
                bytes: 4000 * KV_BYTES_PER_TOKEN,
                last_used_ms: limen_core::now_ms(),
                hits: 0,
            })
            .unwrap();
        let router = Router::new(ModelSpec::demo_models(), cache);
        let decision = router
            .decide(&RoutingRequest {
                prefix_hash: 42,
                input_tokens: 4000,
                output_tokens: 200,
                deadline_ms: 300,
                latency_weight: 0.001,
                tenant: default_tenant(),
            })
            .unwrap()
            .expect("decision");
        assert_eq!(decision.model_id, "qwen-plus");
        assert!(decision.cached_tokens > 0);
        assert!(decision.explanation.contains("action="));
    }

    #[test]
    fn cold_cache_prefers_cheapest_model() {
        let router = Router::with_defaults();
        let decision = router
            .decide(&RoutingRequest {
                prefix_hash: 999,
                input_tokens: 1000,
                output_tokens: 100,
                deadline_ms: 10_000,
                latency_weight: 0.0,
                tenant: default_tenant(),
            })
            .unwrap()
            .expect("decision");
        assert_eq!(decision.model_id, "gpt-4o-mini");
        assert_eq!(decision.cache_action, "recompute");
    }

    #[test]
    fn pinned_prefix_constrains_the_decision_table() {
        use crate::compat::KvCompatibility;

        let registry = Arc::new(KvRegistry::default());
        for model in ModelSpec::demo_models() {
            registry
                .register(KvCompatibility {
                    model_id: model.id.clone(),
                    family: model.kv_family,
                    version: "v1".into(),
                    prefix_affinity: true,
                })
                .unwrap();
        }
        registry.pin(77, "gpt-4o").unwrap();
        let router = Router::with_registry(
            ModelSpec::demo_models(),
            CacheStore::new(64 * 1024 * 1024, 60_000),
            registry,
        );
        let decision = router
            .decide(&RoutingRequest {
                prefix_hash: 77,
                input_tokens: 1000,
                output_tokens: 100,
                deadline_ms: 10_000,
                latency_weight: 0.0,
                tenant: default_tenant(),
            })
            .unwrap()
            .expect("decision");
        assert_eq!(decision.model_id, "gpt-4o");
    }
}
