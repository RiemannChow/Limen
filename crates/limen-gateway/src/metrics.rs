//! Lightweight Prometheus-style metrics: counters, latency histograms, and
//! per-model token usage accounting.
//!
//! Usage has two sources, kept separate on purpose. When an upstream reports a
//! `usage` block, that block is the billable truth and is recorded as settled
//! usage. Otherwise the gateway falls back to the caller's declared token counts
//! and the routing table's estimate, which stays visible as estimated usage so
//! operators can tell the two apart.

use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

#[derive(Debug, Clone, Default)]
struct ModelUsageRaw {
    calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    cached_tokens: u64,
    cost_micro_usd: u64,
    settled_cost_micro_usd: u64,
    settled_calls: u64,
}

/// Per-model usage exposed through `/v1/usage`.
#[derive(Debug, Clone, Serialize)]
pub struct ModelUsage {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub cost_usd: f64,
    /// Cost computed from provider-reported tokens, not the routing estimate.
    pub settled_cost_usd: f64,
    pub settled_calls: u64,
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
    /// Cost settled from provider-reported usage.
    pub settled_cost_usd: f64,
    pub cost_divergences: u64,
    pub cost_divergence_usd: f64,
    pub deadline_exceeded: u64,
    pub budget_overruns: u64,
    pub budget_rejections: u64,
    pub requests_with_usage: u64,
    pub by_model: BTreeMap<String, ModelUsage>,
}

/// Bucket upper bounds in milliseconds, roughly log-spaced.
///
/// The top bound is 10s: anything slower than that is a timeout, and finer
/// resolution there would not change an alert. Averages hide the tail, which is
/// why these exist at all — a gateway that is fine on average and terrible at
/// P99 is a gateway that pages someone at 3am.
pub const LATENCY_BUCKETS_MS: [u64; 13] = [
    1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000,
];

/// One labelled latency series: per-bucket counts plus sum and count.
///
/// Recording is lock-free. Callers hold a read lock only long enough to clone
/// the `Arc`, so a scrape cannot stall the request path.
#[derive(Debug)]
pub struct Histogram {
    buckets: [AtomicU64; LATENCY_BUCKETS_MS.len()],
    count: AtomicU64,
    /// Sum in microseconds: integers avoid the rounding drift of a float sum,
    /// and millisecond resolution is too coarse for a sub-millisecond p50.
    sum_micros: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }
}

impl Histogram {
    pub fn observe(&self, millis: f64) {
        let millis = millis.max(0.0);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_micros
            .fetch_add((millis * 1_000.0).round() as u64, Ordering::Relaxed);
        // Non-cumulative storage; the renderer accumulates. Incrementing every
        // bucket at or above the sample would cost 13 atomics per request.
        if let Some(index) = LATENCY_BUCKETS_MS
            .iter()
            .position(|bound| millis <= *bound as f64)
        {
            self.buckets[index].fetch_add(1, Ordering::Relaxed);
        }
        // Samples above the last bound only bump count and sum, which is exactly
        // how the implicit `+Inf` bucket works.
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    pub fn sum_millis(&self) -> f64 {
        self.sum_micros.load(Ordering::Relaxed) as f64 / 1_000.0
    }

    /// Cumulative bucket counts, ending with the implicit `+Inf`.
    fn cumulative(&self) -> Vec<u64> {
        let mut running = 0;
        let mut out = Vec::with_capacity(LATENCY_BUCKETS_MS.len() + 1);
        for bucket in &self.buckets {
            running += bucket.load(Ordering::Relaxed);
            out.push(running);
        }
        out.push(self.count());
        out
    }
}

/// All latency series, keyed by `route|status_class`.
#[derive(Debug, Default)]
pub struct LatencyHistograms {
    series: RwLock<BTreeMap<String, Arc<Histogram>>>,
}

impl LatencyHistograms {
    pub fn observe(&self, route: &str, status_class: &str, millis: f64) {
        let key = format!("{route}|{status_class}");
        let existing = self
            .series
            .read()
            .ok()
            .and_then(|series| series.get(&key).cloned());
        let histogram = match existing {
            Some(histogram) => histogram,
            None => {
                let mut series = match self.series.write() {
                    Ok(series) => series,
                    Err(poisoned) => poisoned.into_inner(),
                };
                series
                    .entry(key)
                    .or_insert_with(|| Arc::new(Histogram::default()))
                    .clone()
            }
        };
        histogram.observe(millis);
    }

    pub fn render(&self, name: &str, out: &mut String) {
        let series = match self.series.read() {
            Ok(series) => series,
            Err(poisoned) => poisoned.into_inner(),
        };
        if series.is_empty() {
            return;
        }
        out.push_str(&format!("# TYPE {name} histogram\n"));
        for (key, histogram) in series.iter() {
            let (route, status) = key.split_once('|').unwrap_or((key.as_str(), ""));
            let route = escape_label(route);
            let labels = format!("route=\"{route}\",status=\"{status}\"");
            let cumulative = histogram.cumulative();
            for (index, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
                out.push_str(&format!(
                    "{name}_bucket{{{labels},le=\"{bound}\"}} {}\n",
                    cumulative[index]
                ));
            }
            out.push_str(&format!(
                "{name}_bucket{{{labels},le=\"+Inf\"}} {}\n",
                cumulative[LATENCY_BUCKETS_MS.len()]
            ));
            out.push_str(&format!(
                "{name}_sum{{{labels}}} {:.3}\n",
                histogram.sum_millis()
            ));
            out.push_str(&format!("{name}_count{{{labels}}} {}\n", histogram.count()));
        }
    }
}

/// Collapse a request path into a bounded label.
///
/// Label cardinality is the classic way to kill a Prometheus instance: a raw
/// path would create a new series per task id. Static segments survive, segments
/// that look like ids become `{id}`, and a path with
/// more than six segments collapses the tail into `{rest}`.
pub fn route_label(path: &str) -> String {
    if path == "/" {
        return "/".to_string();
    }
    let mut kept: Vec<String> = Vec::new();
    for segment in path.trim_start_matches('/').split('/') {
        if segment.is_empty() {
            continue;
        }
        if kept.len() == 6 {
            kept.push("{rest}".to_string());
            break;
        }
        // A digit, a hyphen (ids are `task-<hash>`, traces `tr-<hash>`) or an
        // implausible length. Static route segments in this API have none of
        // those, so a new one would have to be collapsed deliberately.
        let looks_like_id = !is_version_prefix(segment)
            && (segment
                .chars()
                .any(|character| character.is_ascii_digit() || character == '-')
                || segment.len() > 24);
        kept.push(if looks_like_id {
            "{id}".to_string()
        } else {
            segment.to_string()
        });
    }
    format!("/{}", kept.join("/"))
}

/// `v1`, `v2`, `v10`: an API version is a static segment, not an id, even
/// though it contains a digit.
fn is_version_prefix(segment: &str) -> bool {
    match segment.strip_prefix('v') {
        Some(rest) => !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// `2xx` / `4xx` / ... for the status label.
pub fn status_class(status: u16) -> String {
    format!("{}xx", status / 100)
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
    settled_cost_micro_usd: AtomicU64,
    real_prompt_tokens: AtomicU64,
    real_completion_tokens: AtomicU64,
    real_cached_tokens: AtomicU64,
    cost_divergences: AtomicU64,
    cost_divergence_micro_usd: AtomicU64,
    pub deadline_exceeded: AtomicU64,
    pub budget_overruns: AtomicU64,
    budget_rejections: AtomicU64,
    /// HTTP request latency, labelled by route and status class.
    pub latency: LatencyHistograms,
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

    /// Record the final, provider-reported usage for one request. Unlike
    /// [`Metrics::record_usage`] this is the billable truth: tokens and cost
    /// come from the upstream `usage` block, not from the routing estimate.
    pub fn record_settled_usage(
        &self,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cached_tokens: u64,
        cost_usd: f64,
    ) {
        let cached = cached_tokens.min(prompt_tokens);
        let micros = (cost_usd.max(0.0) * 1_000_000.0).round() as u64;
        self.input_tokens
            .fetch_add(prompt_tokens, Ordering::Relaxed);
        self.output_tokens
            .fetch_add(completion_tokens, Ordering::Relaxed);
        self.cached_tokens.fetch_add(cached, Ordering::Relaxed);
        self.cost_micro_usd.fetch_add(micros, Ordering::Relaxed);
        self.settled_cost_micro_usd
            .fetch_add(micros, Ordering::Relaxed);
        self.real_prompt_tokens
            .fetch_add(prompt_tokens, Ordering::Relaxed);
        self.real_completion_tokens
            .fetch_add(completion_tokens, Ordering::Relaxed);
        self.real_cached_tokens.fetch_add(cached, Ordering::Relaxed);

        if let Ok(mut usage) = self.usage.lock() {
            let entry = usage.entry(model.to_string()).or_default();
            entry.calls += 1;
            entry.settled_calls += 1;
            entry.input_tokens += prompt_tokens;
            entry.output_tokens += completion_tokens;
            entry.cached_tokens += cached;
            entry.cost_micro_usd += micros;
            entry.settled_cost_micro_usd += micros;
        }
    }

    /// Record that the provider-reported cost moved away from the routing
    /// estimate by more than the configured tolerance.
    pub fn record_cost_divergence(&self, estimated_usd: f64, actual_usd: f64) {
        let delta = (actual_usd - estimated_usd).abs();
        self.cost_divergences.fetch_add(1, Ordering::Relaxed);
        self.cost_divergence_micro_usd
            .fetch_add((delta * 1_000_000.0).round() as u64, Ordering::Relaxed);
    }

    pub fn bump_budget_rejection(&self) {
        Self::bump(&self.budget_rejections);
    }

    pub fn bump_deadline_exceeded(&self) {
        Self::bump(&self.deadline_exceeded);
    }

    pub fn bump_budget_overrun(&self) {
        Self::bump(&self.budget_overruns);
    }

    /// Consistent view of the aggregate and per-model counters.
    pub fn usage_snapshot(&self) -> UsageSnapshot {
        let input_tokens = self.input_tokens.load(Ordering::Relaxed);
        let output_tokens = self.output_tokens.load(Ordering::Relaxed);
        let cached_tokens = self.cached_tokens.load(Ordering::Relaxed);
        let micro_usd = self.cost_micro_usd.load(Ordering::Relaxed);
        let settled_micro_usd = self.settled_cost_micro_usd.load(Ordering::Relaxed);
        let real_prompt_tokens = self.real_prompt_tokens.load(Ordering::Relaxed);
        let real_completion_tokens = self.real_completion_tokens.load(Ordering::Relaxed);
        let real_cached_tokens = self.real_cached_tokens.load(Ordering::Relaxed);
        let cost_divergences = self.cost_divergences.load(Ordering::Relaxed);
        let cost_divergence_micro_usd = self.cost_divergence_micro_usd.load(Ordering::Relaxed);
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
                        settled_cost_usd: raw.settled_cost_micro_usd as f64 / 1_000_000.0,
                        settled_calls: raw.settled_calls,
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
            settled_cost_usd: settled_micro_usd as f64 / 1_000_000.0,
            cost_divergences,
            cost_divergence_usd: cost_divergence_micro_usd as f64 / 1_000_000.0,
            deadline_exceeded: Self::get(&self.deadline_exceeded),
            budget_overruns: Self::get(&self.budget_overruns),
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
            "# TYPE limen_settled_cost_usd counter".to_string(),
            format!("limen_settled_cost_usd {:.6}", snapshot.settled_cost_usd),
            "# TYPE limen_cost_divergences_total counter".to_string(),
            format!("limen_cost_divergences_total {}", snapshot.cost_divergences),
            "# TYPE limen_cost_divergence_usd counter".to_string(),
            format!(
                "limen_cost_divergence_usd {:.6}",
                snapshot.cost_divergence_usd
            ),
            "# TYPE limen_deadline_exceeded_total counter".to_string(),
            format!(
                "limen_deadline_exceeded_total {}",
                snapshot.deadline_exceeded
            ),
            "# TYPE limen_budget_overruns_total counter".to_string(),
            format!("limen_budget_overruns_total {}", snapshot.budget_overruns),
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
        lines.push("# TYPE limen_model_settled_cost_usd counter".to_string());
        lines.push("# TYPE limen_model_settled_requests_total counter".to_string());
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
            lines.push(format!(
                "limen_model_settled_cost_usd{{model=\"{model}\"}} {:.6}",
                usage.settled_cost_usd
            ));
            lines.push(format!(
                "limen_model_settled_requests_total{{model=\"{model}\"}} {}",
                usage.settled_calls
            ));
        }
        let mut body = lines.join("\n");
        body.push('\n');
        self.latency
            .render("limen_http_request_duration_ms", &mut body);
        body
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

    fn bucket_line(rendered: &str, route: &str, status: &str, le: &str) -> u64 {
        let needle = format!("route=\"{route}\",status=\"{status}\",le=\"{le}\"}} ");
        rendered
            .lines()
            .find(|line| line.contains(&needle))
            .unwrap_or_else(|| panic!("no bucket {le} for {route}/{status} in:\n{rendered}"))
            .rsplit(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn histogram_buckets_are_cumulative() {
        let histograms = LatencyHistograms::default();
        for millis in [0.4, 3.0, 7.0, 60.0, 20_000.0] {
            histograms.observe("/v1/invoke", "2xx", millis);
        }
        let mut out = String::new();
        histograms.render("d", &mut out);

        // Cumulative: a sample at 3ms is counted by the 5ms bucket and everything
        // above it, but not by the 2ms bucket.
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "1"), 1);
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "2"), 1);
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "5"), 2);
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "10"), 3);
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "100"), 4);
        // The 20s sample is above the last bound, so only +Inf sees it.
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "10000"), 4);
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "+Inf"), 5);
        assert!(out.contains("d_sum{route=\"/v1/invoke\",status=\"2xx\"} 20070.400"));
        assert!(out.contains("d_count{route=\"/v1/invoke\",status=\"2xx\"} 5"));
    }

    #[test]
    fn histogram_separates_routes_and_status_classes() {
        let histograms = LatencyHistograms::default();
        histograms.observe("/v1/invoke", "2xx", 5.0);
        histograms.observe("/v1/invoke", "4xx", 1.0);
        histograms.observe("/v1/trace", "2xx", 1.0);
        let mut out = String::new();
        histograms.render("d", &mut out);
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "+Inf"), 1);
        assert_eq!(bucket_line(&out, "/v1/invoke", "4xx", "+Inf"), 1);
        assert_eq!(bucket_line(&out, "/v1/trace", "2xx", "+Inf"), 1);
        // Three distinct series, so three _count lines.
        assert_eq!(out.matches("d_count{").count(), 3);
    }

    #[test]
    fn p99_is_computable_from_the_buckets() {
        // The point of a histogram: a P99 without keeping every sample.
        let histograms = LatencyHistograms::default();
        for _ in 0..990 {
            histograms.observe("/v1/invoke", "2xx", 4.0);
        }
        for _ in 0..10 {
            histograms.observe("/v1/invoke", "2xx", 900.0);
        }
        let mut out = String::new();
        histograms.render("d", &mut out);
        let total = bucket_line(&out, "/v1/invoke", "2xx", "+Inf");
        assert_eq!(total, 1000);

        // P99 = the 990th sample. The 5ms bucket already holds 990, so the
        // answer lands in that bucket, not in the tail.
        let at_five = bucket_line(&out, "/v1/invoke", "2xx", "5");
        assert_eq!(at_five, 990);
        assert!(at_five as f64 / total as f64 >= 0.99);
        // P99.5 would need the tail, which is the whole reason for the tail.
        assert!(bucket_line(&out, "/v1/invoke", "2xx", "500") < total);
        assert_eq!(bucket_line(&out, "/v1/invoke", "2xx", "1000"), total);
    }

    #[test]
    fn route_labels_stay_bounded() {
        assert_eq!(route_label("/"), "/");
        assert_eq!(route_label("/v1/invoke"), "/v1/invoke");
        assert_eq!(route_label("/v1/cache/pin"), "/v1/cache/pin");
        assert_eq!(
            route_label("/v1/bus/tasks/task-f185d48407501bf4/messages"),
            "/v1/bus/tasks/{id}/messages"
        );
        assert_eq!(
            route_label("/v1/bus/tasks/task-a/messages"),
            route_label("/v1/bus/tasks/task-b/messages"),
            "ids must not create new series"
        );
        // A deep path collapses its tail rather than multiplying series.
        assert_eq!(route_label("/a/b/c/d/e"), "/a/b/c/d/e");
        assert_eq!(route_label("/a/b/c/d/e/f/g"), "/a/b/c/d/e/f/{rest}");
        assert_eq!(status_class(200), "2xx");
        assert_eq!(status_class(429), "4xx");
        assert_eq!(status_class(503), "5xx");
    }

    #[test]
    fn empty_histogram_renders_nothing() {
        let histograms = LatencyHistograms::default();
        let mut out = String::new();
        histograms.render("d", &mut out);
        assert!(out.is_empty(), "no series must mean no TYPE line");
    }

    #[test]
    fn settled_usage_is_the_billable_truth() {
        let metrics = Metrics::new();
        metrics.record_settled_usage("model-a", 900, 100, 300, 0.0042);
        metrics.record_cost_divergence(0.003, 0.0042);
        let snapshot = metrics.usage_snapshot();
        assert_eq!(snapshot.input_tokens, 900);
        assert_eq!(snapshot.output_tokens, 100);
        assert_eq!(snapshot.cached_tokens, 300);
        assert_eq!(snapshot.real_prompt_tokens, 900);
        assert_eq!(snapshot.real_completion_tokens, 100);
        assert!((snapshot.settled_cost_usd - 0.0042).abs() < 1e-9);
        assert_eq!(snapshot.cost_divergences, 1);
        assert!((snapshot.cost_divergence_usd - 0.0012).abs() < 1e-9);
        let model = &snapshot.by_model["model-a"];
        assert_eq!(model.settled_calls, 1);
        assert!((model.settled_cost_usd - 0.0042).abs() < 1e-9);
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
