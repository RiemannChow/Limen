//! Inbound authentication and admission control for the HTTP surface.
//!
//! Limen is the only door agents use to reach tools and models, so in a real
//! deployment the door has to be locked. This module owns three guards that run
//! before any handler:
//!
//! * **Authentication** — a bearer credential (or `x-limen-token`) is required
//!   on every non-public route when `security.require_auth` is on. Missing or
//!   wrong credentials fail closed with `401`, never "allow by default".
//! * **Rate limiting** — a process-wide token bucket caps the request rate so a
//!   single runaway agent loop cannot starve every other tenant. Rejections are
//!   `429` with `Retry-After`.
//! * **Request limits** — a body size ceiling and an in-flight concurrency
//!   ceiling keep one oversized or slow request from exhausting memory or
//!   worker threads.
//!
//! Authentication and rate limiting are enforced as middleware so a route can
//! never be added without them; the body and concurrency limits are applied as
//! router layers next to the same middleware stack.

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ring::digest;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::config::SecurityConfig;
use crate::pipeline::Gateway;

/// Routes reachable without a credential: liveness, readiness, metrics, and the
/// static console shell. Everything else is protected.
pub const DEFAULT_PUBLIC_PATHS: [&str; 5] = ["/", "/console", "/healthz", "/readyz", "/metrics"];

/// Header accepted in addition to `Authorization: Bearer <token>`.
pub const TOKEN_HEADER: &str = "x-limen-token";

/// Resolved security settings plus the live rate-limiter state.
///
/// Built once at startup from [`SecurityConfig`] so the request path never
/// re-reads configuration or allocates on the happy path.
#[derive(Debug)]
pub struct SecurityPolicy {
    pub require_auth: bool,
    pub public_paths: Vec<String>,
    pub max_body_bytes: usize,
    pub max_concurrency: usize,
    tokens: Vec<String>,
    limiter: Option<RateLimiter>,
}

impl SecurityPolicy {
    pub fn new(config: &SecurityConfig) -> Self {
        let tokens = config
            .tokens
            .iter()
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty())
            .collect();
        let limiter = if config.rate_limit_rps == 0 {
            None
        } else {
            let burst = config.rate_limit_burst.max(config.rate_limit_rps);
            Some(RateLimiter::new(config.rate_limit_rps, burst))
        };
        Self {
            require_auth: config.require_auth,
            public_paths: config
                .public_paths
                .iter()
                .map(|path| path.trim().to_string())
                .filter(|path| !path.is_empty())
                .collect(),
            max_body_bytes: config.max_body_bytes,
            max_concurrency: config.max_concurrency,
            tokens,
            limiter,
        }
    }

    pub fn rate_limit_rps(&self) -> u32 {
        self.limiter
            .as_ref()
            .map(|limiter| limiter.per_second)
            .unwrap_or(0)
    }

    pub fn is_public(&self, path: &str) -> bool {
        let path = path.split('?').next().unwrap_or(path);
        self.public_paths.iter().any(|public| public == path)
    }

    /// Constant-time membership test over the configured credentials.
    pub fn accepts(&self, presented: &str) -> bool {
        let presented = presented.trim();
        if presented.is_empty() {
            return false;
        }
        // Fold every comparison so the response time does not reveal which
        // token matched or how far down the list the match was.
        let mut matched = false;
        for token in &self.tokens {
            matched |= constant_time_eq(token.as_bytes(), presented.as_bytes());
        }
        matched
    }

    /// Consume one unit of rate budget. Always true when no limit is set.
    pub fn try_acquire(&self) -> bool {
        match &self.limiter {
            Some(limiter) => limiter.try_acquire(),
            None => true,
        }
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Actor written to change-audit records.
///
/// The raw credential is never stored. When auth is enabled, only a credential
/// that passed `SecurityPolicy::accepts` is reduced to a truncated SHA-256
/// fingerprint, so the trail can answer "who" without becoming a second secret
/// store. With auth disabled the caller is recorded as anonymous; a presented
/// token may still be fingerprinted, but is explicitly marked unauthenticated.
pub fn audit_actor(policy: &SecurityPolicy, headers: &HeaderMap) -> Value {
    match presented_token(headers) {
        Some(token) if !policy.require_auth || policy.accepts(token) => json!({
            "kind": "credential",
            "fingerprint": token_fingerprint(token),
            "authenticated": policy.require_auth,
        }),
        _ => json!({
            "kind": "anonymous",
            "authenticated": false,
        }),
    }
}

fn token_fingerprint(token: &str) -> String {
    let sum = digest::digest(&digest::SHA256, token.trim().as_bytes());
    sum.as_ref()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Pull the presented credential out of the request headers.
pub fn presented_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        let value = value.trim();
        if let Some(rest) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        {
            let rest = rest.trim();
            if !rest.is_empty() {
                return Some(rest);
            }
        }
    }
    headers
        .get(TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

/// Token-bucket rate limiter shared by every connection.
#[derive(Debug)]
struct RateLimiter {
    per_second: u32,
    burst: f64,
    bucket: Mutex<Bucket>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    fn new(per_second: u32, burst: u32) -> Self {
        Self {
            per_second,
            burst: burst as f64,
            bucket: Mutex::new(Bucket {
                tokens: burst as f64,
                last: Instant::now(),
            }),
        }
    }

    fn try_acquire(&self) -> bool {
        // A poisoned mutex means a previous holder panicked; recover the guard
        // instead of failing the request, so the limiter never becomes a
        // single point of failure.
        let mut bucket = match self.bucket.lock() {
            Ok(bucket) => bucket,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        bucket.tokens = (bucket.tokens + elapsed * f64::from(self.per_second)).min(self.burst);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Reject requests without a valid credential. Public paths pass through.
pub async fn require_token(
    State(gateway): State<Arc<Gateway>>,
    request: Request,
    next: Next,
) -> Response {
    let policy = &gateway.security;
    if !policy.require_auth || policy.is_public(request.uri().path()) {
        return next.run(request).await;
    }
    match presented_token(request.headers()) {
        Some(token) if policy.accepts(token) => next.run(request).await,
        _ => {
            gateway
                .metrics
                .auth_failures
                .fetch_add(1, Ordering::Relaxed);
            unauthorized()
        }
    }
}

/// Reject requests once the process-wide rate budget is exhausted.
pub async fn rate_limit(
    State(gateway): State<Arc<Gateway>>,
    request: Request,
    next: Next,
) -> Response {
    let policy = &gateway.security;
    if policy.is_public(request.uri().path()) || policy.try_acquire() {
        return next.run(request).await;
    }
    gateway.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
    too_many_requests(policy.rate_limit_rps())
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer realm=\"limen\"")],
        Json(json!({
            "error": "missing or invalid credential",
            "hint": "send `Authorization: Bearer <token>` or `x-limen-token: <token>`",
        })),
    )
        .into_response()
}

fn too_many_requests(per_second: u32) -> Response {
    let retry_after = if per_second == 0 {
        1
    } else {
        (1.0 / f64::from(per_second)).ceil().max(1.0) as u64
    };
    (
        StatusCode::TOO_MANY_REQUESTS,
        [("retry-after", retry_after.to_string())],
        Json(json!({
            "error": "rate limit exceeded",
            "retry_after_seconds": retry_after,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn policy(config: SecurityConfig) -> SecurityPolicy {
        SecurityPolicy::new(&config)
    }

    fn config_with_token(token: &str) -> SecurityConfig {
        SecurityConfig {
            require_auth: true,
            tokens: vec![token.to_string()],
            ..SecurityConfig::default()
        }
    }

    #[test]
    fn accepts_the_configured_bearer_token() {
        let policy = policy(config_with_token("s3cret"));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer s3cret"),
        );
        assert_eq!(presented_token(&headers), Some("s3cret"));
        assert!(policy.accepts("s3cret"));
    }

    #[test]
    fn accepts_the_alternate_token_header() {
        let mut headers = HeaderMap::new();
        headers.insert(TOKEN_HEADER, HeaderValue::from_static("abc123"));
        assert_eq!(presented_token(&headers), Some("abc123"));
    }

    #[test]
    fn rejects_unknown_and_malformed_credentials() {
        let policy = policy(config_with_token("s3cret"));
        assert!(policy.accepts("s3cret ")); // surrounding whitespace is trimmed
        assert!(!policy.accepts("s3cres"));
        assert!(!policy.accepts(""));
        assert!(!policy.accepts("s3cret-and-more"));

        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(presented_token(&headers), None);

        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(presented_token(&headers), None);
    }

    #[test]
    fn public_paths_are_exempt_from_auth() {
        let policy = policy(config_with_token("s3cret"));
        for path in DEFAULT_PUBLIC_PATHS {
            assert!(policy.is_public(path), "{path} should be public");
        }
        assert!(policy.is_public("/metrics?format=prometheus"));
        assert!(!policy.is_public("/v1/invoke"));
        assert!(!policy.is_public("/mcp/tools/call"));
    }

    #[test]
    fn rate_limiter_enforces_burst_then_refills() {
        let limiter = RateLimiter::new(1000, 2);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire(), "burst of 2 must be exhausted");
        // Refill is time based; a fresh limiter with a large burst always
        // admits, which is what the disabled-limit path relies on.
        let generous = RateLimiter::new(1_000_000, 1_000_000);
        for _ in 0..1000 {
            assert!(generous.try_acquire());
        }
    }

    #[test]
    fn zero_rate_limit_disables_the_limiter() {
        let policy = policy(SecurityConfig {
            rate_limit_rps: 0,
            ..SecurityConfig::default()
        });
        assert_eq!(policy.rate_limit_rps(), 0);
        for _ in 0..1000 {
            assert!(policy.try_acquire());
        }
    }

    #[test]
    fn audit_actor_records_a_fingerprint_and_never_the_token() {
        let policy = policy(config_with_token("s3cret-audit-token"));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer s3cret-audit-token"),
        );

        let actor = audit_actor(&policy, &headers);
        assert_eq!(actor["kind"], "credential");
        assert_eq!(actor["authenticated"], true);
        assert_eq!(actor["fingerprint"].as_str().unwrap().len(), 16);
        assert!(!actor.to_string().contains("s3cret-audit-token"));

        headers.clear();
        let anonymous = audit_actor(&policy, &headers);
        assert_eq!(anonymous["kind"], "anonymous");
        assert_eq!(anonymous["authenticated"], false);
    }

    #[test]
    fn audit_actor_rejects_an_unknown_credential() {
        let policy = policy(config_with_token("s3cret"));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        let actor = audit_actor(&policy, &headers);
        assert_eq!(actor["kind"], "anonymous");
    }
}
