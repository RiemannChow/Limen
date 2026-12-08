//! Synthetic load simulation comparing joint scheduling with price-first routing.

use crate::engine::Router;
use crate::model::{CacheEntry, CacheStore, ModelSpec, KV_BYTES_PER_TOKEN};
use limen_core::{fnv1a64, short_hash, Xorshift};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimConfig {
    #[serde(default = "default_requests")]
    pub requests: usize,
    #[serde(default = "default_seed")]
    pub seed: u64,
    /// Number of distinct prompt prefixes; smaller means more locality.
    #[serde(default = "default_prefix_pool")]
    pub prefix_pool: usize,
    #[serde(default = "default_capacity")]
    pub cache_capacity_bytes: u64,
    #[serde(default = "default_ttl")]
    pub ttl_ms: u128,
    #[serde(default = "default_deadline")]
    pub deadline_ms: u64,
    #[serde(default = "default_weight")]
    pub latency_weight: f64,
}

fn default_requests() -> usize {
    4096
}
fn default_seed() -> u64 {
    42
}
fn default_prefix_pool() -> usize {
    48
}
fn default_capacity() -> u64 {
    256 * 1024 * 1024
}
fn default_ttl() -> u128 {
    600_000
}
fn default_deadline() -> u64 {
    200
}
fn default_weight() -> f64 {
    0.0005
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            requests: 4096,
            seed: 42,
            prefix_pool: 48,
            cache_capacity_bytes: 256 * 1024 * 1024,
            ttl_ms: 600_000,
            deadline_ms: 200,
            latency_weight: 0.0005,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationReport {
    pub requests: usize,
    pub baseline_input_cost_usd: f64,
    pub joint_input_cost_usd: f64,
    pub baseline_ttft_ms: f64,
    pub joint_ttft_ms: f64,
    pub baseline_score_usd: f64,
    pub joint_score_usd: f64,
    pub cost_gain: f64,
    pub ttft_speedup: f64,
    pub score_gain: f64,
    pub cache_hits: u64,
    pub decisions: BTreeMap<String, usize>,
}

pub fn simulate(config: &SimConfig) -> SimulationReport {
    let models = ModelSpec::demo_models();
    // Both schedulers observe the same physical cache. The joint router's
    // candidate set is therefore a strict superset of the baseline's choice.
    let shared_cache = CacheStore::new(config.cache_capacity_bytes, config.ttl_ms);
    let joint = Router::new(models.clone(), shared_cache.clone());
    let cheapest = models
        .iter()
        .min_by(|a, b| {
            a.input_price_per_mtok
                .partial_cmp(&b.input_price_per_mtok)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .expect("demo models are not empty")
        .clone();
    let mut rng = Xorshift::new(config.seed);

    let pool = config.prefix_pool.max(1);
    let weights: Vec<f64> = (0..pool).map(|i| 1.0 / (i as f64 + 1.0)).collect();
    let total_weight: f64 = weights.iter().sum();

    // Warm different prefixes on different models, as a real shared serving
    // tier would. Price-first routing can only exploit the cheap-model half.
    let seeded_at = limen_core::now_ms();
    for index in 0..pool {
        let prefix = format!("prefix-{}", short_hash(&format!("p{index}")));
        let model = if index % 2 == 0 {
            &models[0]
        } else {
            &models[3]
        };
        let _ = shared_cache.insert(CacheEntry {
            key: fnv1a64(&prefix),
            model_id: model.id.clone(),
            kv_family: model.kv_family.clone(),
            tokens: 4000,
            bytes: 4000 * KV_BYTES_PER_TOKEN,
            last_used_ms: seeded_at,
            hits: 0,
        });
    }

    let mut report = SimulationReport {
        requests: config.requests,
        baseline_input_cost_usd: 0.0,
        joint_input_cost_usd: 0.0,
        baseline_ttft_ms: 0.0,
        joint_ttft_ms: 0.0,
        baseline_score_usd: 0.0,
        joint_score_usd: 0.0,
        cost_gain: 1.0,
        ttft_speedup: 1.0,
        score_gain: 1.0,
        cache_hits: 0,
        decisions: BTreeMap::new(),
    };

    for _ in 0..config.requests {
        let mut pick = rng.next_f64() * total_weight;
        let mut prefix_index = pool - 1;
        for (index, weight) in weights.iter().enumerate() {
            if pick <= *weight {
                prefix_index = index;
                break;
            }
            pick -= *weight;
        }
        let prefix = format!("prefix-{}", short_hash(&format!("p{prefix_index}")));
        let key = fnv1a64(&prefix);
        let input_tokens = 1200 + (rng.below(8) as u64) * 400;
        let output_tokens = 128 + (rng.below(4) as u64) * 128;
        let deadline_ms = config.deadline_ms + (rng.below(3) as u64) * 50;
        let now = limen_core::now_ms();

        // Baseline: cheapest model first, then a cache lookup for that model.
        let warm = shared_cache.peek(key, &BTreeSet::from([cheapest.kv_family.clone()]), now);
        let cached = warm
            .as_ref()
            .map(|entry| entry.tokens.min(input_tokens))
            .unwrap_or(0);
        let billable = input_tokens - cached;
        let baseline_input_cost = cheapest.input_cost(billable);
        let baseline_output_cost = cheapest.output_cost(output_tokens);
        let baseline_ttft = cheapest.ttft_base_ms + cheapest.prefill_ms(billable);
        let baseline_score = baseline_input_cost
            + baseline_output_cost
            + config.latency_weight * (baseline_ttft - deadline_ms as f64).max(0.0);
        // Joint: one decision table over all models and cache actions.
        let request = crate::engine::RoutingRequest {
            prefix_hash: key,
            input_tokens,
            output_tokens,
            deadline_ms,
            latency_weight: config.latency_weight,
            tenant: "default".to_string(),
        };
        if let Some(decision) = joint.decide(&request).expect("joint decision") {
            let joint_score = decision.estimated_input_cost_usd
                + decision.estimated_output_cost_usd
                + config.latency_weight
                    * (decision.estimated_ttft_ms - deadline_ms as f64).max(0.0);
            report.joint_input_cost_usd += decision.estimated_input_cost_usd;
            report.joint_ttft_ms += decision.estimated_ttft_ms;
            report.joint_score_usd += joint_score;
            if decision.cache_action == "reuse" {
                report.cache_hits += 1;
            }
            *report
                .decisions
                .entry(format!("{}:{}", decision.model_id, decision.cache_action))
                .or_insert(0) += 1;
        }

        report.baseline_input_cost_usd += baseline_input_cost;
        report.baseline_ttft_ms += baseline_ttft;
        report.baseline_score_usd += baseline_score;
    }

    if report.joint_input_cost_usd > 0.0 {
        report.cost_gain = report.baseline_input_cost_usd / report.joint_input_cost_usd;
    }
    if report.joint_ttft_ms > 0.0 {
        report.ttft_speedup = report.baseline_ttft_ms / report.joint_ttft_ms;
    }
    if report.joint_score_usd > 0.0 {
        report.score_gain = report.baseline_score_usd / report.joint_score_usd;
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joint_schedule_never_worse_than_price_first() {
        let config = SimConfig {
            requests: 2000,
            seed: 11,
            prefix_pool: 24,
            ..SimConfig::default()
        };
        let report = simulate(&config);
        assert_eq!(report.requests, 2000);
        assert!(report.decisions.len() > 1);
        assert!(report.joint_score_usd <= report.baseline_score_usd * 1.0001);
        assert!(report.score_gain >= 0.9999);
    }

    #[test]
    fn simulation_is_reproducible() {
        let config = SimConfig {
            requests: 200,
            seed: 3,
            ..SimConfig::default()
        };
        let a = simulate(&config);
        let b = simulate(&config);
        assert_eq!(a.baseline_score_usd, b.baseline_score_usd);
        assert_eq!(a.joint_score_usd, b.joint_score_usd);
    }
}
