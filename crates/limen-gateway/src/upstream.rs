//! Pluggable upstream model adapters.
//!
//! The first implementation targets the OpenAI-compatible chat-completions
//! shape. It is deliberately behind a trait so local models and other
//! providers can be added without touching the gateway pipeline.

use limen_core::{now_ms, Json, LimenError, Result};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn new(role: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub max_tokens: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    #[serde(default)]
    pub cached_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub id: String,
    pub model: String,
    pub content: String,
    pub usage: Usage,
    #[serde(default)]
    pub finish_reason: Option<String>,
}

/// Runtime configuration for an HTTP upstream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub endpoint: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: usize,
    #[serde(default = "default_breaker_threshold")]
    pub breaker_threshold: u64,
    #[serde(default = "default_breaker_cooldown_ms")]
    pub breaker_cooldown_ms: u128,
}

fn default_timeout_ms() -> u64 {
    30_000
}
fn default_max_retries() -> usize {
    2
}
fn default_breaker_threshold() -> u64 {
    5
}
fn default_breaker_cooldown_ms() -> u128 {
    10_000
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            api_key: None,
            timeout_ms: default_timeout_ms(),
            max_retries: default_max_retries(),
            breaker_threshold: default_breaker_threshold(),
            breaker_cooldown_ms: default_breaker_cooldown_ms(),
        }
    }
}

impl UpstreamConfig {
    pub fn validate(&self) -> Result<()> {
        if self.endpoint.trim().is_empty() {
            return Err(LimenError::InvalidInput(
                "upstream.endpoint must not be empty".into(),
            ));
        }
        if self.timeout_ms == 0 {
            return Err(LimenError::InvalidInput(
                "upstream.timeout_ms must be > 0".into(),
            ));
        }
        if self.breaker_threshold == 0 {
            return Err(LimenError::InvalidInput(
                "upstream.breaker_threshold must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Provider-neutral adapter used by the gateway pipeline.
pub trait Upstream: Send + Sync {
    fn pool(&self) -> Option<&crate::providers::Pool> {
        None
    }
    fn chat_traced(
        &self,
        request: UpstreamRequest,
        deadline: Option<u64>,
        _trace: &str,
    ) -> Result<UpstreamResponse> {
        self.chat_with_deadline(request, deadline)
    }
    fn name(&self) -> &'static str;
    fn chat(&self, request: UpstreamRequest) -> Result<UpstreamResponse>;

    /// Chat with the request-level deadline applied. Adapters that can bound
    /// their transport override this; the default keeps in-process adapters
    /// working without a timeout knob.
    fn chat_with_deadline(
        &self,
        request: UpstreamRequest,
        deadline_ms: Option<u64>,
    ) -> Result<UpstreamResponse> {
        let _ = deadline_ms;
        self.chat(request)
    }

    /// Yield raw SSE `data:` payloads. Adapters that cannot stream return an
    /// error so the gateway can fail closed instead of silently degrading.
    fn stream(
        &self,
        _request: UpstreamRequest,
    ) -> Result<Box<dyn Iterator<Item = Result<String>> + Send>> {
        Err(LimenError::Storage(
            "streaming is not supported by this upstream".into(),
        ))
    }
}

/// Failure counter that temporarily opens after repeated failures.
#[derive(Debug, Default)]
pub struct CircuitBreaker {
    failures: AtomicU64,
    open_until_ms: AtomicU64,
}

impl CircuitBreaker {
    pub fn before_call(&self) -> Result<()> {
        let until = self.open_until_ms.load(Ordering::Relaxed);
        if u128::from(until) > now_ms() {
            return Err(LimenError::Capacity(format!(
                "upstream circuit open until {until}ms"
            )));
        }
        Ok(())
    }

    pub fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.open_until_ms.store(0, Ordering::Relaxed);
    }

    pub fn record_failure(&self, threshold: u64, cooldown_ms: u128) {
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures >= threshold {
            self.open_until_ms
                .store((now_ms() + cooldown_ms) as u64, Ordering::Relaxed);
        }
    }
}

/// Blocking HTTP adapter for OpenAI-compatible endpoints.
pub struct HttpUpstream {
    config: UpstreamConfig,
    breaker: CircuitBreaker,
}

impl HttpUpstream {
    pub fn new(config: UpstreamConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            breaker: CircuitBreaker::default(),
        })
    }
}

impl HttpUpstream {
    /// Effective transport timeout: the request deadline can only tighten the
    /// configured timeout, never extend it.
    fn bounded_timeout_ms(&self, deadline_ms: Option<u64>) -> u64 {
        deadline_ms
            .map(|deadline| deadline.min(self.config.timeout_ms))
            .unwrap_or(self.config.timeout_ms)
    }

    pub fn open_until(&self) -> u64 {
        self.breaker.open_until_ms.load(Ordering::Relaxed)
    }
    pub fn observed_chat(
        &self,
        request: UpstreamRequest,
        deadline: Option<u64>,
        attempts: &mut Vec<Attempt>,
    ) -> Result<UpstreamResponse> {
        let timeout_ms = self.bounded_timeout_ms(deadline);
        if timeout_ms == 0 {
            return Err(LimenError::Capacity(
                "request deadline exceeded before upstream call".into(),
            ));
        }
        self.breaker.before_call()?;
        let mut last_error = String::from("no attempt made");
        let auth = self
            .config
            .api_key
            .as_ref()
            .map(|key| format!("Bearer {key}"));
        let started = std::time::Instant::now();
        let budget = Duration::from_millis(timeout_ms);

        for _attempt in 0..=self.config.max_retries {
            let elapsed = started.elapsed();
            let Some(remaining) = budget.checked_sub(elapsed) else {
                last_error = "request deadline exceeded".into();
                break;
            };
            if remaining.is_zero() {
                last_error = "request deadline exceeded".into();
                break;
            }
            let mut call = ureq::post(&self.config.endpoint).timeout(remaining);
            if let Some(header) = &auth {
                call = call.set("Authorization", header);
            }
            match send(call, serde_json::to_value(&request)?, attempts) {
                Ok(response) => {
                    let body: Json = response.into_json()?;
                    let parsed = parse_openai_response(&body)?;
                    self.breaker.record_success();
                    return Ok(parsed);
                }
                Err(HttpFailure::Status(code)) => {
                    last_error = format!("upstream returned HTTP {code}");
                    if (500..600).contains(&code) || code == 429 {
                        continue;
                    }
                    return Err(LimenError::Storage(last_error));
                }
                Err(HttpFailure::Transport(error)) => {
                    last_error = error;
                }
            }
        }

        self.breaker.record_failure(
            self.config.breaker_threshold,
            self.config.breaker_cooldown_ms,
        );
        Err(LimenError::Capacity(format!(
            "upstream call failed within {timeout_ms}ms: {last_error}"
        )))
    }
}

impl Upstream for HttpUpstream {
    fn name(&self) -> &'static str {
        "openai-compatible-http"
    }

    fn chat(&self, request: UpstreamRequest) -> Result<UpstreamResponse> {
        self.observed_chat(request, None, &mut Vec::new())
    }

    fn chat_with_deadline(
        &self,
        request: UpstreamRequest,
        deadline_ms: Option<u64>,
    ) -> Result<UpstreamResponse> {
        self.observed_chat(request, deadline_ms, &mut Vec::new())
    }

    fn stream(
        &self,
        request: UpstreamRequest,
    ) -> Result<Box<dyn Iterator<Item = Result<String>> + Send>> {
        self.observed_stream(request, &mut Vec::new())
    }
}

#[derive(Serialize)]
pub struct Attempt {
    pub status: u16,
    pub ms: u64,
}

enum HttpFailure {
    Status(u16),
    Transport(String),
}

fn send(
    call: ureq::Request,
    body: Json,
    attempts: &mut Vec<Attempt>,
) -> std::result::Result<ureq::Response, HttpFailure> {
    let start = std::time::Instant::now();
    let result = call.send_json(body);
    let status = match &result {
        Ok(response) => response.status(),
        Err(ureq::Error::Status(code, _)) => *code,
        Err(_) => 0,
    };
    attempts.push(Attempt {
        status,
        ms: start.elapsed().as_millis() as u64,
    });
    result.map_err(|error| match error {
        ureq::Error::Status(code, _) => HttpFailure::Status(code),
        other => HttpFailure::Transport(other.to_string()),
    })
}

impl HttpUpstream {
    pub fn observed_stream(
        &self,
        request: UpstreamRequest,
        attempts: &mut Vec<Attempt>,
    ) -> Result<Box<dyn Iterator<Item = Result<String>> + Send>> {
        use std::io::BufRead;

        self.breaker.before_call()?;
        let mut call = ureq::post(&self.config.endpoint)
            .timeout(Duration::from_millis(self.config.timeout_ms));
        if let Some(key) = &self.config.api_key {
            call = call.set("Authorization", &format!("Bearer {key}"));
        }
        let response = match send(call, serde_json::to_value(request)?, attempts) {
            Ok(response) => response,
            Err(HttpFailure::Status(code)) => {
                if code != 429 && !(500..600).contains(&code) {
                    return Err(LimenError::Storage(format!(
                        "upstream stream returned HTTP {code}"
                    )));
                }
                self.breaker.record_failure(
                    self.config.breaker_threshold,
                    self.config.breaker_cooldown_ms,
                );
                return Err(LimenError::Capacity(format!(
                    "upstream stream returned HTTP {code}"
                )));
            }
            Err(HttpFailure::Transport(error)) => {
                self.breaker.record_failure(
                    self.config.breaker_threshold,
                    self.config.breaker_cooldown_ms,
                );
                return Err(LimenError::Capacity(error));
            }
        };
        self.breaker.record_success();

        let mut lines = std::io::BufReader::new(response.into_reader()).lines();
        Ok(Box::new(std::iter::from_fn(move || loop {
            match lines.next() {
                Some(Ok(line)) => {
                    let Some(data) = line.strip_prefix("data:") else {
                        continue;
                    };
                    let payload = data.trim();
                    if payload.is_empty() || payload == "[DONE]" {
                        continue;
                    }
                    return Some(Ok(payload.to_string()));
                }
                Some(Err(error)) => return Some(Err(LimenError::Io(error))),
                None => return None,
            }
        })))
    }
}

/// Parse the subset of an OpenAI-compatible response Limen needs.
pub fn parse_openai_response(body: &Json) -> Result<UpstreamResponse> {
    let id = body
        .get("id")
        .and_then(Json::as_str)
        .unwrap_or("chatcmpl-limen")
        .to_string();
    let model = body
        .get("model")
        .and_then(Json::as_str)
        .unwrap_or("unknown")
        .to_string();
    let content = body
        .pointer("/choices/0/message/content")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let finish_reason = body
        .pointer("/choices/0/finish_reason")
        .and_then(Json::as_str)
        .map(str::to_string);
    let usage_value = body.get("usage").unwrap_or(&Json::Null);
    let usage = Usage {
        prompt_tokens: usage_value
            .get("prompt_tokens")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        completion_tokens: usage_value
            .get("completion_tokens")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        total_tokens: usage_value
            .get("total_tokens")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        cached_tokens: usage_value
            .pointer("/prompt_tokens_details/cached_tokens")
            .and_then(Json::as_u64)
            .unwrap_or(0),
    };
    Ok(UpstreamResponse {
        provider: None,
        id,
        model,
        content,
        usage,
        finish_reason,
    })
}

/// Deterministic adapter used in tests and local dry runs.
#[cfg(test)]
pub struct MockUpstream {
    pub response: UpstreamResponse,
    pub stream_frames: Vec<String>,
}

#[cfg(test)]
impl Upstream for MockUpstream {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn chat(&self, _request: UpstreamRequest) -> Result<UpstreamResponse> {
        Ok(self.response.clone())
    }

    fn stream(
        &self,
        _request: UpstreamRequest,
    ) -> Result<Box<dyn Iterator<Item = Result<String>> + Send>> {
        let frames = self.stream_frames.clone();
        Ok(Box::new(frames.into_iter().map(Ok)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_openai_compatible_usage() {
        let body = json!({
            "id": "chatcmpl-1",
            "model": "gpt-4o-mini",
            "choices": [{"message": {"role": "assistant", "content": "hello"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "total_tokens": 120,
                "prompt_tokens_details": {"cached_tokens": 40}
            }
        });
        let parsed = parse_openai_response(&body).unwrap();
        assert_eq!(parsed.id, "chatcmpl-1");
        assert_eq!(parsed.content, "hello");
        assert_eq!(parsed.usage.prompt_tokens, 100);
        assert_eq!(parsed.usage.completion_tokens, 20);
        assert_eq!(parsed.usage.cached_tokens, 40);
    }

    #[test]
    fn request_deadline_only_tightens_the_transport_timeout() {
        let upstream = HttpUpstream::new(UpstreamConfig {
            endpoint: "http://127.0.0.1:1/v1/chat/completions".into(),
            timeout_ms: 30_000,
            ..UpstreamConfig::default()
        })
        .unwrap();
        assert_eq!(upstream.bounded_timeout_ms(Some(1_500)), 1_500);
        assert_eq!(upstream.bounded_timeout_ms(Some(60_000)), 30_000);
        assert_eq!(upstream.bounded_timeout_ms(None), 30_000);
    }

    #[test]
    fn a_spent_deadline_never_reaches_the_network() {
        let upstream = HttpUpstream::new(UpstreamConfig {
            endpoint: "http://127.0.0.1:1/v1/chat/completions".into(),
            ..UpstreamConfig::default()
        })
        .unwrap();
        let error = upstream
            .chat_with_deadline(
                UpstreamRequest {
                    model: "gpt-4o-mini".into(),
                    messages: vec![ChatMessage::new("user", "hi")],
                    stream: false,
                    temperature: None,
                    max_tokens: None,
                },
                Some(0),
            )
            .unwrap_err();
        assert!(error.to_string().contains("deadline"), "{error}");
    }

    #[test]
    fn circuit_breaker_opens_and_resets() {
        let breaker = CircuitBreaker::default();
        for _ in 0..3 {
            breaker.record_failure(3, 60_000);
        }
        assert!(breaker.before_call().is_err());
        breaker.record_success();
        assert!(breaker.before_call().is_ok());
    }

    #[test]
    fn mock_upstream_returns_configured_response() {
        let upstream = MockUpstream {
            response: UpstreamResponse {
                provider: None,
                id: "mock-1".into(),
                model: "mock-model".into(),
                content: "ok".into(),
                usage: Usage {
                    total_tokens: 5,
                    ..Usage::default()
                },
                finish_reason: Some("stop".into()),
            },
            stream_frames: Vec::new(),
        };
        let response = upstream
            .chat(UpstreamRequest {
                model: "mock-model".into(),
                messages: vec![ChatMessage::new("user", "hi")],
                stream: false,
                temperature: None,
                max_tokens: None,
            })
            .unwrap();
        assert_eq!(response.content, "ok");
    }
}
