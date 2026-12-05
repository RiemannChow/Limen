//! Minimal Prometheus-style counters for the gateway data plane.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug, Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub allowed: AtomicU64,
    pub denied: AtomicU64,
    pub escalated: AtomicU64,
    pub errors: AtomicU64,
    pub cache_reuse: AtomicU64,
    pub backpressure: AtomicU64,
    pub started: std::sync::Mutex<Option<Instant>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started: std::sync::Mutex::new(Some(Instant::now())),
            ..Self::default()
        }
    }

    pub fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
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
        let mut lines = vec![
            "# TYPE limen_requests_total counter".to_string(),
            format!("limen_requests_total {}", Self::get(&self.requests)),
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
            "# TYPE limen_uptime_milliseconds gauge".to_string(),
            format!("limen_uptime_milliseconds {}", self.uptime_ms()),
        ];
        lines.push(String::new());
        lines.join("\n")
    }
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
}
