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
    #[serde(default)]
    pub free: bool,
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

use crate::upstream::{Attempt, Usage};
use limen_cache::ModelSpec;
use limen_core::{now_ms, Json};
use serde_json::json;
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    revision: u64,
    providers: Vec<Switch>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Switch {
    name: String,
    enabled: bool,
}

#[derive(Clone)]
struct Target {
    spec: Arc<Provider>,
    http: Option<Arc<HttpUpstream>>,
    enabled: bool,
}

impl Target {
    fn enable(&mut self, enabled: bool) -> Result<()> {
        if enabled && self.http.is_none() {
            let p = &self.spec;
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
            self.http = Some(Arc::new(HttpUpstream::new(config)?));
        }
        self.enabled = enabled;
        Ok(())
    }
}

#[derive(Default, Serialize)]
struct Stats {
    calls: u64,
    successes: u64,
    total_ms: u64,
    last_status: u16,
    last_success: bool,
}

#[derive(Default)]
struct Live {
    order: Vec<Target>,
    revision: u64,
    stats: BTreeMap<String, Stats>,
    recent: VecDeque<Json>,
    latest: Option<Json>,
    day: u128,
    savings: f64,
    sequence: u64,
}

const DAY: u128 = 86_400_000;
const HISTORY: usize = 100;

pub struct Pool {
    live: Mutex<Live>,
    prices: Vec<ModelSpec>,
}

impl Pool {
    #[cfg(test)]
    pub fn new(entries: &[Provider]) -> Result<Self> {
        Self::with_prices(entries, vec![])
    }

    pub fn with_prices(entries: &[Provider], prices: Vec<ModelSpec>) -> Result<Self> {
        validate(entries)?;
        let mut live = Live::default();
        for p in entries {
            let mut t = Target {
                spec: Arc::new(p.clone()),
                http: None,
                enabled: false,
            };
            t.enable(p.enabled)?;
            live.order.push(t);
        }
        Ok(Self {
            live: Mutex::new(live),
            prices,
        })
    }

    pub fn available(&self) -> BTreeSet<String> {
        self.live
            .lock()
            .unwrap()
            .order
            .iter()
            .filter(|t| t.enabled)
            .flat_map(|t| t.spec.models.keys().cloned())
            .collect()
    }

    // Apply a complete permutation atomically. Keep existing breakers across toggles.
    pub fn apply(&self, edit: Schedule) -> Result<()> {
        let mut live = self.live.lock().unwrap();
        if edit.revision != live.revision {
            return Err(LimenError::InvalidInput(
                "schedule changed; refresh before editing".into(),
            ));
        }
        let invalid =
            || LimenError::InvalidInput("expected each configured provider exactly once".into());
        if edit.providers.len() != live.order.len() {
            return Err(invalid());
        }
        let mut old = live
            .order
            .iter()
            .map(|t| (t.spec.name.clone(), t.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut next = Vec::new();
        for row in edit.providers {
            let mut target = old.remove(&row.name).ok_or_else(invalid)?;
            target.enable(row.enabled)?;
            next.push(target);
        }
        live.order = next;
        live.revision += 1;
        Ok(())
    }

    pub fn snapshot(&self) -> Json {
        let live = self.live.lock().unwrap();
        let now = now_ms();
        let providers = live
            .order
            .iter()
            .map(|t| {
                let p = &t.spec;
                json!({"name":p.name,"models":p.models,"free":p.free,"enabled":t.enabled,
                "stats":live.stats.get(&p.name),
                "open_until":t.http.as_ref().map_or(0,|h|h.open_until())})
            })
            .collect::<Vec<_>>();
        json!({"revision":live.revision,"providers":providers,"now":now,
            "latest":live.latest,"history":live.recent,
            "saved_usd":if live.day==now/DAY {live.savings}else{0.0}})
    }

    fn dispatch<T>(
        &self,
        request: UpstreamRequest,
        deadline: Option<u64>,
        trace: &str,
        mut send: impl FnMut(
            &HttpUpstream,
            UpstreamRequest,
            Option<u64>,
            &mut Vec<Attempt>,
        ) -> Result<T>,
        mut annotate: impl FnMut(&mut T, &str) -> Option<Usage>,
    ) -> Result<T> {
        let started = Instant::now();
        // Never hold the control lock during network I/O.
        let order = self.live.lock().unwrap().order.clone();
        let mut outcome = Err(LimenError::Capacity(
            "no enabled provider for this model".into(),
        ));
        let mut steps = Vec::new();
        let mut hit = None;
        let mut saved = 0.0;
        for target in order.iter().filter(|t| t.enabled) {
            let p = &target.spec;
            let Some(alias) = p.models.get(&request.model) else {
                continue;
            };
            let remaining =
                deadline.map(|ms| ms.saturating_sub(started.elapsed().as_millis() as u64));
            if remaining == Some(0) {
                steps.push(json!({"name":p.name,"alias":alias,"result":"deadline"}));
                outcome = Err(LimenError::Capacity(
                    "request deadline exceeded before provider call".into(),
                ));
                break;
            }
            let http = target.http.as_ref().expect("enabled target has transport");
            let mut call = request.clone();
            call.model.clone_from(alias);
            let mut attempts = Vec::new();
            let before = Instant::now();
            outcome = send(http, call, remaining, &mut attempts);
            let ms = before.elapsed().as_millis() as u64;
            let skipped = attempts.is_empty() && matches!(outcome, Err(LimenError::Capacity(_)));
            let result = if skipped {
                "open"
            } else if outcome.is_ok() {
                "ok"
            } else {
                "failed"
            };
            steps.push(
                json!({"name":p.name,"alias":alias,"ms":ms,"attempts":attempts,"result":result}),
            );
            if !skipped {
                let mut live = self.live.lock().unwrap();
                let stats = live.stats.entry(p.name.clone()).or_default();
                stats.calls += 1;
                stats.successes += u64::from(outcome.is_ok());
                stats.total_ms += ms;
                stats.last_success = outcome.is_ok();
                stats.last_status = attempts.last().map_or(0, |a| a.status);
            }
            if let Ok(answer) = &mut outcome {
                let usage = annotate(answer, &p.name);
                hit = Some(json!({"name":p.name,"model":request.model,"alias":alias}));
                if p.free {
                    if let (Some(u), Some(m)) =
                        (usage, self.prices.iter().find(|m| m.id == request.model))
                    {
                        saved = m.input_cost(u.prompt_tokens) + m.output_cost(u.completion_tokens);
                    }
                }
            }
            if !matches!(outcome, Err(LimenError::Capacity(_))) {
                break;
            }
        }
        let mut live = self.live.lock().unwrap();
        let now = now_ms();
        if live.day != now / DAY {
            live.day = now / DAY;
            live.savings = 0.0;
        }
        live.savings += saved;
        if hit.is_some() {
            live.latest = hit;
        }
        live.sequence += 1;
        let id = live.sequence;
        if live.recent.len() >= HISTORY {
            live.recent.pop_back();
        }
        live.recent.push_front(
            json!({"id":id,"trace":trace,"time":now,"model":request.model,
            "stream":request.stream,"success":outcome.is_ok(),"steps":steps,"saved_usd":saved}),
        );
        outcome
    }
}

impl Upstream for Pool {
    fn pool(&self) -> Option<&Pool> {
        Some(self)
    }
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
        self.chat_traced(request, deadline, "")
    }
    fn chat_traced(
        &self,
        request: UpstreamRequest,
        deadline: Option<u64>,
        trace: &str,
    ) -> Result<UpstreamResponse> {
        self.dispatch(
            request,
            deadline,
            trace,
            |http, call, remaining, attempts| http.observed_chat(call, remaining, attempts),
            |response, name| {
                response.provider = Some(name.into());
                Some(response.usage.clone())
            },
        )
    }
    fn stream(
        &self,
        request: UpstreamRequest,
    ) -> Result<Box<dyn Iterator<Item = Result<String>> + Send>> {
        self.dispatch(
            request,
            None,
            "",
            |http, call, _, attempts| http.observed_stream(call, attempts),
            |_, _| None,
        )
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
    fn schedule_is_atomic_and_keeps_secrets_out_of_history() {
        let mut free = entry("free", "http://localhost");
        free.free = true;
        free.http.api_key = Some("test-secret".into());
        let mut price = ModelSpec::demo_models().remove(0);
        price.id = "logical".into();
        price.input_price_per_mtok = 2.;
        let pool =
            Pool::with_prices(&[entry("paid", "http://localhost"), free], vec![price]).unwrap();
        let edit = |revision, second| {
            serde_json::from_value(json!({"revision":revision,"providers":[
                {"name":"free","enabled":true},{"name":second,"enabled":false}
            ]}))
            .unwrap()
        };
        assert!(pool.apply(edit(0, "free")).is_err());
        assert_eq!(pool.snapshot()["providers"][0]["name"], "paid");
        pool.apply(edit(0, "paid")).unwrap();
        assert!(pool.apply(edit(0, "paid")).is_err());
        pool.dispatch(
            request(),
            None,
            "trace-a",
            |_, call, _, attempts| {
                assert_eq!(call.model, "free");
                attempts.push(Attempt { status: 429, ms: 1 });
                attempts.push(Attempt { status: 200, ms: 3 });
                Ok(())
            },
            |_, _| {
                Some(Usage {
                    prompt_tokens: 500000,
                    ..Default::default()
                })
            },
        )
        .unwrap();
        let view = pool.snapshot();
        assert_eq!(view["saved_usd"], 1.);
        assert_eq!(view["history"][0]["trace"], "trace-a");
        assert_eq!(
            view["history"][0]["steps"][0]["attempts"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(!view.to_string().contains("test-secret"));
        assert!(!view.to_string().contains("localhost"));
        for _ in 0..HISTORY {
            assert!(pool.chat_with_deadline(request(), Some(0)).is_err());
        }
        assert_eq!(
            pool.snapshot()["history"].as_array().unwrap().len(),
            HISTORY
        );
        pool.live.lock().unwrap().day = 0;
        assert_eq!(pool.snapshot()["saved_usd"], 0.);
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
        let result: Result<()> = pool.dispatch(
            request(),
            None,
            "",
            |_, call, _, _| {
                seen.push(call.model);
                Err(LimenError::Storage("permanent".into()))
            },
            |_, _| None,
        );
        assert!(result.is_err());
        assert_eq!(seen, ["first"]);
        assert!(pool
            .dispatch::<()>(request(), Some(0), "", |_, _, _, _| panic!(), |_, _| None)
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
            let view = pool.snapshot();
            assert_eq!(view["history"][0]["steps"][0]["attempts"][0]["status"], 429);
            assert_eq!(view["history"][0]["steps"][1]["attempts"][0]["status"], 200);
            assert_eq!(view["latest"]["name"], "b");
            assert_eq!(view["providers"][0]["stats"]["successes"], 0);
            assert_eq!(view["providers"][1]["stats"]["successes"], 1);
        }
    }
}
