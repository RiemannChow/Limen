//! Ordered, operator-approved destinations for each logical model.
use crate::upstream::{HttpUpstream, Upstream, UpstreamConfig, UpstreamRequest, UpstreamResponse};
use limen_core::{LimenError, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub name: String,
    pub enabled: bool,
    pub models: BTreeMap<String, String>,
    pub http: UpstreamConfig,
    #[serde(default)]
    pub api_key_env: Option<String>,
}

pub fn validate(entries: &[Provider]) -> Result<()> {
    let mut names = std::collections::HashSet::new();
    for p in entries {
        if p.name.trim().is_empty()
            || !names.insert(&p.name)
            || p.models.is_empty()
            || p.models
                .iter()
                .any(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
            || (p.api_key_env.is_some() && p.http.api_key.is_some())
        {
            return Err(LimenError::InvalidInput(format!(
                "invalid or duplicate provider {:?}",
                p.name
            )));
        }
        p.http.validate()?;
    }
    Ok(())
}

struct Target {
    name: String,
    models: BTreeMap<String, String>,
    http: HttpUpstream,
}

pub struct Pool(Vec<Target>);

impl Pool {
    pub fn new(entries: &[Provider]) -> Result<Self> {
        validate(entries)?;
        let mut targets = Vec::new();
        for p in entries.iter().filter(|p| p.enabled) {
            let mut config = p.http.clone();
            if let Some(var) = &p.api_key_env {
                config.api_key = Some(
                    std::env::var(var)
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            LimenError::InvalidInput(format!("missing API key for {}", p.name))
                        })?,
                );
            }
            targets.push(Target {
                name: p.name.clone(),
                models: p.models.clone(),
                http: HttpUpstream::new(config)?,
            });
        }
        Ok(Self(targets))
    }

    fn dispatch<T>(
        &self,
        request: UpstreamRequest,
        deadline: Option<u64>,
        mut send: impl FnMut(&Target, UpstreamRequest, Option<u64>) -> Result<T>,
    ) -> Result<T> {
        let started = Instant::now();
        let mut last = LimenError::Capacity("no enabled provider for this model".into());
        for target in &self.0 {
            let Some(alias) = target.models.get(&request.model) else {
                continue;
            };
            let remaining =
                deadline.map(|ms| ms.saturating_sub(started.elapsed().as_millis() as u64));
            if remaining == Some(0) {
                return Err(LimenError::Capacity(
                    "request deadline exceeded before provider call".into(),
                ));
            }
            let mut call = request.clone();
            call.model.clone_from(alias);
            match send(target, call, remaining) {
                Err(e @ LimenError::Capacity(_)) => last = e,
                result => return result,
            }
        }
        Err(last)
    }
}

impl Upstream for Pool {
    fn name(&self) -> &'static str {
        "provider-pool"
    }
    fn chat(&self, request: UpstreamRequest) -> Result<UpstreamResponse> {
        self.chat_with_deadline(request, None)
    }
    fn chat_with_deadline(
        &self,
        request: UpstreamRequest,
        deadline: Option<u64>,
    ) -> Result<UpstreamResponse> {
        self.dispatch(request, deadline, |target, call, remaining| {
            let mut response = target.http.chat_with_deadline(call, remaining)?;
            response.provider = Some(target.name.clone());
            Ok(response)
        })
    }
    fn stream(
        &self,
        request: UpstreamRequest,
    ) -> Result<Box<dyn Iterator<Item = Result<String>> + Send>> {
        self.dispatch(request, None, |target, call, _| target.http.stream(call))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    fn request() -> UpstreamRequest {
        serde_json::from_value(json!({"model":"logical","messages":[]})).unwrap()
    }

    fn entry(name: &str, endpoint: &str) -> Provider {
        serde_json::from_value(json!({"name":name,"enabled":true,"models":{"logical":name},
        "http":{"endpoint":endpoint,"max_retries":0,"timeout_ms":2000}}))
        .unwrap()
    }

    #[test]
    fn ordered_dispatch_respects_model_switches_and_deadlines() {
        let mut off = entry("off", "http://localhost");
        off.enabled = false;
        off.api_key_env = Some("LIMEN_UNUSED_TEST_KEY".into());
        let mut other = entry("other", "http://localhost");
        other.models = BTreeMap::from([("different".into(), "remote".into())]);
        let pool = Pool::new(&[
            off,
            other,
            entry("first", "http://localhost"),
            entry("second", "http://localhost"),
        ])
        .unwrap();
        let mut seen = vec![];
        let result: Result<()> = pool.dispatch(request(), None, |_, call, _| {
            seen.push(call.model);
            Err(LimenError::Storage("permanent".into()))
        });
        assert!(result.is_err());
        assert_eq!(seen, ["first"]);
        assert!(pool
            .dispatch::<()>(request(), Some(0), |_, _, _| panic!())
            .is_err());
    }

    #[test]
    fn chat_and_stream_fail_over_on_rate_limit() {
        for stream in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let pool = Pool::new(&[entry("a", &url), entry("b", &url)]).unwrap();
            let server = thread::spawn(move || {
                for (alias, status, body) in [
                    ("a", 429, ""),
                    (
                        "b",
                        200,
                        if stream {
                            "data: hello\n\n"
                        } else {
                            r#"{"choices":[{"message":{"content":"hello"}}]}"#
                        },
                    ),
                ] {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                        .unwrap();
                    let mut buf = [0; 4096];
                    let mut wire = String::new();
                    while !wire.contains(&format!(r#""model":"{alias}""#)) {
                        let n = socket.read(&mut buf).unwrap();
                        assert!(n > 0);
                        wire.push_str(std::str::from_utf8(&buf[..n]).unwrap());
                    }
                    write!(socket,"HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
                }
            });
            let mut call = request();
            call.stream = stream;
            if stream {
                assert_eq!(pool.stream(call).unwrap().next().unwrap().unwrap(), "hello");
            } else {
                let answer = pool.chat(call).unwrap();
                assert_eq!(answer.provider.as_deref(), Some("b"));
                assert_eq!(answer.content, "hello");
            }
            server.join().unwrap();
        }
    }
}
