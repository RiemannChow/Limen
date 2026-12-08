//! Lightweight Prometheus-style counters plus per-model token usage accounting.
//!
//! Usage is recorded from the gateway's own joint routing decisions. The gateway
//! does not proxy an upstream model in this version, so token counts are the
//! counts declared by the caller and cost is an estimate from the routing table.

use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[derive(Debug, Clone, Default)]
struct ModelUsageRaw {
    calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    cached_tokens: u64,
    cost_micro_usd: u64,
}

/// Per-model usage exposed through `/v1/usage`.
#[derive(Debug, Clone, Serialize)]
pub struct ModelUsage {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub cost_usd: f64,
}

/// Process-wide usage snapshot exposed through `/v1/usage`.
#[derive(Debug, Clone, Serialize)]
pub struct UsageSnapshot {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub billable_input_tokens: u64,
    pub real_prompt_tokens: u64,
    pub real_completion_tokens: u64,
    pub real_cached_tokens: u64,
    pub real_total_tokens: u64,
    pub estimated_cost_usd: f64,
    pub budget_rejections: u64,
    pub requests_with_usage: u64,
    pub by_model: BTreeMap<String, ModelUsage>,
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub allowed: AtomicU64,
    pub denied: AtomicU64,
    pub escalated: AtomicU64,
    pub errors: AtomicU64,
    pub cache_reuse: AtomicU64,
    pub backpressure: AtomicU64,
    /// Requests rejected for a missing or invalid credential.
    pub auth_failures: AtomicU64,
    /// Requests rejected by the process-wide rate limiter.
    pub rate_limited: AtomicU64,
    input_tokens: AtomicU64,
    output_tokens: AtomicU64,
    cached_tokens: AtomicU64,
    cost_micro_usd: AtomicU64,
    real_prompt_tokens: AtomicU64,
    real_completion_tokens: AtomicU64,
    real_cached_tokens: AtomicU64,
    budget_rejections: AtomicU64,
    usage: Mutex<BTreeMap<String, ModelUsageRaw>>,
    tenant_requests: Mutex<BTreeMap<String, u64>>,
    started: Mutex<Option<Instant>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started: Mutex::new(Some(Instant::now())),
            ..Self::default()
        }
    }

    pub fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tenant(&self, tenant: &str) {
        if let Ok(mut counts) = self.tenant_requests.lock() {
            *counts.entry(tenant.to_string()).or_insert(0) += 1;
        }
    }

    pub fn tenant_snapshot(&self) -> BTreeMap<String, u64> {
        self.tenant_requests
            .lock()
            .map(|counts| counts.clone())
            .unwrap_or_default()
    }

    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }

    /// Record one routed request's token usage and estimated cost.
    pub fn record_usage(
        &self,
        model: &str,
        input_tokens: u64,
        output_tokens: u64,
        cached_tokens: u64,
        cost_usd: f64,
    ) {
        let cached = cached_tokens.min(input_tokens);
        let micros = (cost_usd.max(0.0) * 1_000_000.0).round() as u64;
        self.input_tokens.fetch_add(input_tokens, Ordering::Relaxed);
        self.output_tokens
            .fetch_add(output_tokens, Ordering::Relaxed);
        self.cached_tokens.fetch_add(cached, Ordering::Relaxed);
        self.cost_micro_usd.fetch_add(micros, Ordering::Relaxed);

        if let Ok(mut usage) = self.usage.lock() {
            let entry = usage.entry(model.to_string()).or_default();
            entry.calls += 1;
            entry.input_tokens += input_tokens;
            entry.output_tokens += output_tokens;
            entry.cached_tokens += cached;
            entry.cost_micro_usd += micros;
        }
    }

    /// Record tokens actually reported by an upstream provider.
    pub fn record_real_usage(
        &self,
        prompt_tokens: u64,
        completion_tokens: u64,
        cached_tokens: u64,
    ) {
        self.real_prompt_tokens
            .fetch_add(prompt_tokens, Ordering::Relaxed);
        self.real_completion_tokens
            .fetch_add(completion_tokens, Ordering::Relaxed);
        self.real_cached_tokens
            .fetch_add(cached_tokens, Ordering::Relaxed);
    }

    pub fn bump_budget_rejection(&self) {
        Self::bump(&self.budget_rejections);
    }

    /// Consistent view of the aggregate and per-model counters.
    pub fn usage_snapshot(&self) -> UsageSnapshot {
        let input_tokens = self.input_tokens.load(Ordering::Relaxed);
        let output_tokens = self.output_tokens.load(Ordering::Relaxed);
        let cached_tokens = self.cached_tokens.load(Ordering::Relaxed);
        let micro_usd = self.cost_micro_usd.load(Ordering::Relaxed);
        let real_prompt_tokens = self.real_prompt_tokens.load(Ordering::Relaxed);
        let real_completion_tokens = self.real_completion_tokens.load(Ordering::Relaxed);
        let real_cached_tokens = self.real_cached_tokens.load(Ordering::Relaxed);
        let mut requests_with_usage = 0;
        let mut by_model = BTreeMap::new();

        if let Ok(usage) = self.usage.lock() {
            for (model, raw) in usage.iter() {
                requests_with_usage += raw.calls;
                by_model.insert(
                    model.clone(),
                    ModelUsage {
                        calls: raw.calls,
                        input_tokens: raw.input_tokens,
                        output_tokens: raw.output_tokens,
                        cached_tokens: raw.cached_tokens,
                        cost_usd: raw.cost_micro_usd as f64 / 1_000_000.0,
                    },
                );
            }
        }

        UsageSnapshot {
            input_tokens,
            output_tokens,
            cached_tokens,
            billable_input_tokens: input_tokens.saturating_sub(cached_tokens),
            real_prompt_tokens,
            real_completion_tokens,
            real_cached_tokens,
            real_total_tokens: real_prompt_tokens + real_completion_tokens,
            estimated_cost_usd: micro_usd as f64 / 1_000_000.0,
            budget_rejections: Self::get(&self.budget_rejections),
            requests_with_usage,
            by_model,
        }
    }

    pub fn uptime_ms(&self) -> u128 {
        self.started
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .map(|instant| instant.elapsed().as_millis())
            .unwrap_or(0)
    }

    pub fn render(&self) -> String {
        let snapshot = self.usage_snapshot();
        let mut lines = vec![
            "# TYPE limen_requests_total counter".to_string(),
            format!("limen_requests_total {}", Self::get(&self.requests)),
            "# TYPE limen_tenant_requests_total counter".to_string(),
            "# TYPE limen_decisions_total counter".to_string(),
            format!(
                "limen_decisions_total{{decision=\"allow\"}} {}",
                Self::get(&self.allowed)
            ),
            format!(
                "limen_decisions_total{{decision=\"deny\"}} {}",
                Self::get(&self.denied)
            ),
            format!(
                "limen_decisions_total{{decision=\"escalate\"}} {}",
                Self::get(&self.escalated)
            ),
            "# TYPE limen_errors_total counter".to_string(),
            format!("limen_errors_total {}", Self::get(&self.errors)),
            "# TYPE limen_cache_reuse_total counter".to_string(),
            format!("limen_cache_reuse_total {}", Self::get(&self.cache_reuse)),
            "# TYPE limen_backpressure_total counter".to_string(),
            format!("limen_backpressure_total {}", Self::get(&self.backpressure)),
            "# TYPE limen_auth_failures_total counter".to_string(),
            format!(
                "limen_auth_failures_total {}",
                Self::get(&self.auth_failures)
            ),
            "# TYPE limen_rate_limited_total counter".to_string(),
            format!("limen_rate_limited_total {}", Self::get(&self.rate_limited)),
            "# TYPE limen_tokens_total counter".to_string(),
            format!(
                "limen_tokens_total{{direction=\"input\"}} {}",
                snapshot.input_tokens
            ),
            format!(
                "limen_tokens_total{{direction=\"output\"}} {}",
                snapshot.output_tokens
            ),
            format!(
                "limen_tokens_total{{direction=\"cached\"}} {}",
                snapshot.cached_tokens
            ),
            "# TYPE limen_estimated_cost_usd counter".to_string(),
            format!(
                "limen_estimated_cost_usd {:.6}",
                snapshot.estimated_cost_usd
            ),
            "# TYPE limen_real_tokens_total counter".to_string(),
            format!(
                "limen_real_tokens_total{{direction=\"prompt\"}} {}",
                snapshot.real_prompt_tokens
            ),
            format!(
                "limen_real_tokens_total{{direction=\"completion\"}} {}",
                snapshot.real_completion_tokens
            ),
            format!(
                "limen_real_tokens_total{{direction=\"cached\"}} {}",
                snapshot.real_cached_tokens
            ),
            "# TYPE limen_budget_rejections_total counter".to_string(),
            format!(
                "limen_budget_rejections_total {}",
                snapshot.budget_rejections
            ),
            "# TYPE limen_uptime_milliseconds gauge".to_string(),
            format!("limen_uptime_milliseconds {}", self.uptime_ms()),
        ];

        for (tenant, count) in self.tenant_snapshot() {
            lines.push(format!(
                "limen_tenant_requests_total{{tenant=\"{tenant}\"}} {count}"
            ));
        }
        lines.push("# TYPE limen_model_requests_total counter".to_string());
        lines.push("# TYPE limen_model_tokens_total counter".to_string());
        lines.push("# TYPE limen_model_estimated_cost_usd counter".to_string());
        for (model, usage) in &snapshot.by_model {
            let model = escape_label(model);
            lines.push(format!(
                "limen_model_requests_total{{model=\"{model}\"}} {}",
                usage.calls
            ));
            lines.push(format!(
                "limen_model_tokens_total{{model=\"{model}\",direction=\"input\"}} {}",
                usage.input_tokens
            ));
            lines.push(format!(
                "limen_model_tokens_total{{model=\"{model}\",direction=\"output\"}} {}",
                usage.output_tokens
            ));
            lines.push(format!(
                "limen_model_tokens_total{{model=\"{model}\",direction=\"cached\"}} {}",
                usage.cached_tokens
            ));
            lines.push(format!(
                "limen_model_estimated_cost_usd{{model=\"{model}\"}} {:.6}",
                usage.cost_usd
            ));
        }
        lines.push(String::new());
        lines.join("\n")
    }
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_exports_counters() {
        let metrics = Metrics::new();
        Metrics::bump(&metrics.requests);
        let text = metrics.render();
        assert!(text.contains("limen_requests_total 1"));
        assert!(text.contains("decision=\"deny\""));
    }

    #[test]
    fn records_tokens_and_cost_per_model() {
        let metrics = Metrics::new();
        metrics.record_usage("model-a", 4000, 512, 1500, 0.012345);
        metrics.record_usage("model-a", 1000, 128, 0, 0.005);
        metrics.record_usage("model-b", 200, 64, 0, 0.001);

        let snapshot = metrics.usage_snapshot();
        assert_eq!(snapshot.input_tokens, 5200);
        assert_eq!(snapshot.output_tokens, 704);
        assert_eq!(snapshot.cached_tokens, 1500);
        assert_eq!(snapshot.billable_input_tokens, 3700);
        assert_eq!(snapshot.requests_with_usage, 3);
        assert_eq!(snapshot.by_model["model-a"].calls, 2);
        assert!((snapshot.estimated_cost_usd - 0.018345).abs() < 1e-9);

        let text = metrics.render();
        assert!(text.contains("limen_tokens_total{direction=\"input\"} 5200"));
        assert!(text.contains("limen_model_requests_total{model=\"model-a\"} 2"));
        assert!(
            text.contains("limen_model_tokens_total{model=\"model-b\",direction=\"output\"} 64")
        );
    }
}
