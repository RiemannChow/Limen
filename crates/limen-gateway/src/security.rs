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
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use crate::config::{PrincipalCredential, SecurityConfig};
use crate::pipeline::Gateway;

/// Routes reachable without a credential: liveness, readiness, metrics, and the
/// static console shell. Everything else is protected.
pub const DEFAULT_PUBLIC_PATHS: [&str; 6] = [
    "/",
    "/console",
    "/healthz",
    "/readyz",
    "/metrics",
    // Build identity only: no config values, no credentials. Operators and
    // load balancers need it before a credential is provisioned.
    "/v1/version",
];

/// Header accepted in addition to `Authorization: Bearer <token>`.
pub const TOKEN_HEADER: &str = "x-limen-token";

/// The authenticated caller resolved from a bearer credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub principal: String,
    pub role: String,
    pub scopes: Vec<String>,
    /// Fingerprint of the token that was actually presented, for audit only.
    pub credential_fingerprint: String,
}

impl AuthenticatedPrincipal {
    pub fn is_operator(&self) -> bool {
        self.role == "operator"
    }

    pub fn allows(&self, scope: &str) -> bool {
        if self.is_operator() {
            return true;
        }
        self.scopes.iter().any(|granted| {
            if granted == "*" || granted == scope {
                true
            } else if let Some(prefix) = granted.strip_suffix('*') {
                scope.starts_with(prefix)
            } else {
                false
            }
        })
    }

    pub fn allows_tool(&self, tool: &str) -> bool {
        self.allows(&format!("tool:{tool}")) || self.allows("tool:*")
    }

    pub fn allows_route(&self, route: &str) -> bool {
        self.allows(&format!("route:{route}")) || self.allows("route:*")
    }

    pub fn allows_model(&self, model: &str) -> bool {
        self.allows(&format!("model:{model}")) || self.allows("model:*")
    }
}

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
    /// Accepted credentials. Behind a lock so a rotation can swap the whole set
    /// in one step while requests are in flight: a request either sees the old
    /// set or the new one, never a half-applied mixture.
    credentials: RwLock<Arc<CredentialSet>>,
    limiter: Option<RateLimiter>,
    shared: Option<crate::state::SharedState>,
}

/// Everything a presented token can be checked against, swapped as a unit.
#[derive(Debug, Clone, Default)]
struct CredentialSet {
    /// Legacy unscoped tokens: `principal` becomes `token:<fingerprint>`.
    tokens: Vec<String>,
    credentials: Vec<Credential>,
}

impl CredentialSet {
    fn from_config(config: &SecurityConfig) -> Self {
        let tokens = config
            .tokens
            .iter()
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty())
            .collect();
        let credentials = config
            .principals
            .iter()
            .map(Credential::from_config)
            .collect();
        Self {
            tokens,
            credentials,
        }
    }

    /// Sorted fingerprints of every accepted token.
    ///
    /// Rotation reports are built from these: an operator needs to know that
    /// *a* credential changed, never which token it was.
    fn fingerprints(&self) -> Vec<String> {
        let mut fingerprints: Vec<String> = self
            .tokens
            .iter()
            .chain(
                self.credentials
                    .iter()
                    .flat_map(|entry| entry.tokens.iter()),
            )
            .map(|token| token_fingerprint(token))
            .collect();
        fingerprints.sort();
        fingerprints.dedup();
        fingerprints
    }
}

/// What a credential reload changed, in fingerprint form.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct CredentialReload {
    pub tokens: usize,
    pub principals: usize,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

#[derive(Debug, Clone)]
struct Credential {
    principal: String,
    role: String,
    scopes: Vec<String>,
    tokens: Vec<String>,
}

impl Credential {
    fn from_config(config: &PrincipalCredential) -> Self {
        let mut tokens = vec![config.token.trim().to_string()];
        tokens.extend(
            config
                .previous_tokens
                .iter()
                .map(|token| token.trim().to_string()),
        );
        Self {
            principal: config.principal.trim().to_string(),
            role: config.role.trim().to_string(),
            scopes: config
                .scopes
                .iter()
                .map(|scope| scope.trim().to_string())
                .collect(),
            tokens,
        }
    }
}

impl SecurityPolicy {
    #[cfg(test)]
    pub fn new(config: &SecurityConfig) -> Self {
        Self::with_shared(config, None)
    }

    pub fn with_shared(config: &SecurityConfig, shared: Option<crate::state::SharedState>) -> Self {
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
            credentials: RwLock::new(Arc::new(CredentialSet::from_config(config))),
            limiter,
            shared,
        }
    }

    /// Current credential set, cloned out of the lock so callers never hold it
    /// across the constant-time comparison loops.
    fn credential_set(&self) -> Arc<CredentialSet> {
        match self.credentials.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Replace the accepted credentials in one atomic step.
    ///
    /// Used by `POST /v1/admin/reload` and `SIGHUP`. Nothing else in the policy
    /// moves: limits, public paths and the rate limiter are unchanged, so a
    /// rotation cannot accidentally widen access. Policy and tool-graph changes
    /// are rejected before this point, because they must pass the startup
    /// golden gate.
    pub fn reload(&self, config: &SecurityConfig) -> CredentialReload {
        let previous = self.credential_set();
        let next = Arc::new(CredentialSet::from_config(config));
        let before = previous.fingerprints();
        let after = next.fingerprints();
        let report = CredentialReload {
            tokens: next.tokens.len(),
            principals: next.credentials.len(),
            added: after
                .iter()
                .filter(|fingerprint| !before.contains(fingerprint))
                .cloned()
                .collect(),
            removed: before
                .iter()
                .filter(|fingerprint| !after.contains(fingerprint))
                .cloned()
                .collect(),
        };
        match self.credentials.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
        report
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
        self.resolve(presented).is_some()
    }

    /// Resolve a presented token to its principal. Legacy tokens map to an
    /// unscoped `token:<fingerprint>` identity so old deployments keep working;
    /// named credentials carry role and scopes.
    pub fn resolve(&self, presented: &str) -> Option<AuthenticatedPrincipal> {
        let presented = presented.trim();
        if presented.is_empty() {
            return None;
        }
        let set = self.credential_set();
        let mut matched = false;
        let mut found = None;
        for token in &set.tokens {
            matched |= constant_time_eq(token.as_bytes(), presented.as_bytes());
        }
        if matched {
            found = Some(AuthenticatedPrincipal {
                principal: format!("token:{}", token_fingerprint(presented)),
                role: "agent".into(),
                scopes: vec!["*".into()],
                credential_fingerprint: token_fingerprint(presented),
            });
        }
        for credential in &set.credentials {
            let mut credential_match = false;
            for token in &credential.tokens {
                credential_match |= constant_time_eq(token.as_bytes(), presented.as_bytes());
            }
            if credential_match {
                found = Some(AuthenticatedPrincipal {
                    principal: credential.principal.clone(),
                    role: credential.role.clone(),
                    scopes: credential.scopes.clone(),
                    credential_fingerprint: token_fingerprint(presented),
                });
            }
        }
        found
    }

    /// Consume one unit of rate budget. Always true when no limit is set.
    pub fn try_acquire(&self) -> bool {
        let per_second = self.rate_limit_rps();
        if per_second == 0 {
            return true;
        }
        if let Some(shared) = &self.shared {
            let burst = self
                .limiter
                .as_ref()
                .map(|limiter| limiter.burst as u32)
                .unwrap_or(per_second);
            return shared.try_rate("global", per_second, burst);
        }
        self.limiter
            .as_ref()
            .map(|limiter| limiter.try_acquire())
            .unwrap_or(true)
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
        Some(token) if !policy.require_auth || policy.accepts(token) => {
            let principal = policy.resolve(token);
            json!({
                "kind": "credential",
                "fingerprint": token_fingerprint(token),
                "authenticated": policy.require_auth,
                "principal": principal.as_ref().map(|value| &value.principal),
                "role": principal.as_ref().map(|value| &value.role),
            })
        }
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
    mut request: Request,
    next: Next,
) -> Response {
    let policy = &gateway.security;
    let path = request.uri().path().to_string();
    let principal = presented_token(request.headers()).and_then(|token| policy.resolve(token));
    if !policy.require_auth || policy.is_public(&path) {
        request.extensions_mut().insert(principal);
        return next.run(request).await;
    }
    match principal {
        Some(principal) if principal.allows_route(&path) => {
            request.extensions_mut().insert(Some(principal));
            next.run(request).await
        }
        Some(_) => forbidden(),
        None => {
            gateway
                .metrics
                .auth_failures
                .fetch_add(1, Ordering::Relaxed);
            unauthorized()
        }
    }
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": "credential is not allowed to use this route"})),
    )
        .into_response()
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
    fn reload_swaps_the_credential_set_in_one_step() {
        let policy = policy(SecurityConfig {
            require_auth: true,
            principals: vec![PrincipalCredential {
                principal: "agent:planner".into(),
                token: "token-v1".into(),
                previous_tokens: vec![],
                scopes: vec!["tool:weather".into()],
                role: "agent".into(),
            }],
            ..SecurityConfig::default()
        });
        assert!(policy.accepts("token-v1"));

        let report = policy.reload(&SecurityConfig {
            require_auth: true,
            principals: vec![PrincipalCredential {
                principal: "agent:planner".into(),
                token: "token-v2".into(),
                previous_tokens: vec![],
                scopes: vec!["tool:weather".into()],
                role: "agent".into(),
            }],
            ..SecurityConfig::default()
        });

        // The old token is gone in the same instant the new one appears: a
        // rotation window is expressed with `previous_tokens`, not by leaving
        // both sets live by accident.
        assert!(!policy.accepts("token-v1"));
        assert!(policy.accepts("token-v2"));
        assert_eq!(report.principals, 1);
        assert_eq!(report.added.len(), 1);
        assert_eq!(report.removed.len(), 1);
        // Reports identify credentials by fingerprint, never by value.
        assert!(!format!("{report:?}").contains("token-v"));
    }

    #[test]
    fn reload_keeps_the_rotation_window_open() {
        let policy = policy(SecurityConfig {
            require_auth: true,
            principals: vec![PrincipalCredential {
                principal: "agent:planner".into(),
                token: "old".into(),
                previous_tokens: vec![],
                scopes: vec![],
                role: "agent".into(),
            }],
            ..SecurityConfig::default()
        });

        // Stage two: the new token is active, the old one is retired but still
        // accepted until the next deploy removes it from `previous_tokens`.
        let report = policy.reload(&SecurityConfig {
            require_auth: true,
            principals: vec![PrincipalCredential {
                principal: "agent:planner".into(),
                token: "new".into(),
                previous_tokens: vec!["old".into()],
                scopes: vec![],
                role: "agent".into(),
            }],
            ..SecurityConfig::default()
        });
        assert!(policy.accepts("new"));
        assert!(policy.accepts("old"));
        assert_eq!(report.added.len(), 1);
        assert!(report.removed.is_empty());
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
    fn named_principals_resolve_scopes_and_rotated_tokens() {
        let config = SecurityConfig {
            require_auth: true,
            principals: vec![PrincipalCredential {
                principal: "agent:seek".into(),
                token: "new-token".into(),
                previous_tokens: vec!["old-token".into()],
                scopes: vec!["tool:fetch_url".into(), "model:gpt-*".into()],
                role: "agent".into(),
            }],
            ..SecurityConfig::default()
        };
        let policy = policy(config);
        for token in ["new-token", "old-token"] {
            let principal = policy.resolve(token).unwrap();
            assert_eq!(principal.principal, "agent:seek");
            assert!(principal.allows_tool("fetch_url"));
            assert!(!principal.allows_tool("delete_records"));
            assert!(principal.allows_model("gpt-4o-mini"));
            assert!(!principal.allows_model("qwen-plus"));
            assert!(!principal.allows_route("/v1/audit/golden"));
            assert!(!principal.is_operator());
        }
        assert!(policy.resolve("retired-token").is_none());
    }

    #[test]
    fn operator_principals_bypass_narrow_scopes() {
        let config = SecurityConfig {
            principals: vec![PrincipalCredential {
                principal: "human:alice".into(),
                token: "operator-token".into(),
                previous_tokens: Vec::new(),
                scopes: Vec::new(),
                role: "operator".into(),
            }],
            ..SecurityConfig::default()
        };
        let principal = policy(config).resolve("operator-token").unwrap();
        assert!(principal.is_operator());
        assert!(principal.allows_tool("wire_transfer"));
        assert!(principal.allows_route("/v1/audit/golden"));
        assert!(principal.allows_model("any-model"));
    }

    #[test]
    fn audit_actor_names_the_resolved_principal() {
        let config = SecurityConfig {
            require_auth: true,
            principals: vec![PrincipalCredential {
                principal: "agent:seek".into(),
                token: "named-token".into(),
                previous_tokens: Vec::new(),
                scopes: vec![],
                role: "agent".into(),
            }],
            ..SecurityConfig::default()
        };
        let policy = policy(config);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer named-token"),
        );
        let actor = audit_actor(&policy, &headers);
        assert_eq!(actor["principal"], "agent:seek");
        assert_eq!(actor["role"], "agent");
        assert!(!actor.to_string().contains("named-token"));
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
