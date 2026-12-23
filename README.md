# Limen

**English** | [简体中文](README.zh-CN.md)

**An execution boundary for agent traffic, not a smarter reverse proxy.**

Most LLM gateways optimise two numbers: which model to call and how many tokens it cost. Agent traffic breaks that frame. It is stateful, multi-step, has a double attack surface (untrusted content + privileged tools), and its tool context keeps growing. Limen is built around those properties.

## What is implemented

| Crate | Role | Structural idea |
| --- | --- | --- |
| `limen-audit` | Semantic firewall | Bounded forward reachability over an enabled-tool graph. Denies the **enabling step**, not just the final tool call. Latent taint is tracked as a POMDP-style belief and projected into the abstract state. Includes deterministic grey-box fuzzing. |
| `limen-cache` | Joint scheduler | One decision table over `model × {reuse, migrate, compress, recompute, discard}`, scored by money, prefill time and SLO penalty. KV cache is a first-class scheduling object. Includes a reproducible load simulation. |
| `limen-mcp` | Tool-surface convergence | Clients see `tool_search` + `execute_tool`. The gateway keeps a hybrid BM25 + hashed-dense index with reciprocal rank fusion and returns top-k compact descriptors. OpenAPI documents become MCP tools. |
| `limen-bus` | A2A message bus | Bounded per-task channels, explicit backpressure signals that propagate upstream, durable JSONL journal, replay by sequence and kind, validated task state machine. |
| `limen-trace` | Learning signals | Structured spans queryable by agent/tool/status/text, mined into failure patterns and tool success statistics — the same data powers audit and agent self-improvement. |
| `limen-gateway` | Data plane | HTTP API + CLI wiring all five modules into one fail-closed pipeline. |

## Quick start

```bash
cargo test --workspace
cargo run -p limen-gateway -- doctor
cargo run -p limen-gateway -- fuzz --iterations 1024
cargo run -p limen-gateway -- simulate --requests 4096
cargo run -p limen-gateway -- serve --listen 127.0.0.1:8080
```

`--listen` also reads `LIMEN_LISTEN`.

Then open **http://127.0.0.1:8080/** for the built-in interactive test console. It is a single self-contained HTML page served by the gateway with no external assets, and it exercises the same HTTP endpoints as any client: one-click allow / deny / escalation demos, a live decision pipeline, a trace-driven span waterfall, the agent fleet overview, semantic fuzzing, MCP tool search, A2A bus backpressure and replay, trace queries, learning signals and cache simulation.

With a custom policy/model/tool set:

```bash
cargo run -p limen-gateway -- serve --config examples/config.json
```

## Provider priority

Copy [the provider example](examples/providers.json), replace the illustrative URLs, aliases, model limits and prices, and set the named environment variables for enabled providers. Start with `cargo run -p limen-gateway -- serve --config examples/providers.json`. Use either `providers` or the legacy `upstream`. Restart after edits.

In pool mode, send `model: "flash"` to chat completions. Invoke chooses among covered logical models. Each provider maps logical IDs to remote IDs. Put included quotas first and enable paid fallback only if approved. Each enabled destination may receive the prompt. Limen does not query balances or guarantee free use. Accounting uses logical model prices.

After local retries, HTTP 429, 5xx, transport failures and open circuits advance to the next matching entry. Other 4xx errors stop dispatch. Chat shares its deadline across attempts and reports the winner in `limen.provider`. SSE only switches before the stream opens. A transport retry can duplicate a billable request.

### Scheduling dashboard

Open [Model scheduling](http://localhost:8080/console#schedule). With no pool configured, the optional preview runs entirely in the browser. For a live pool, drag rows or use the arrows to reorder, and toggle providers to change routing for new requests. Changes are audited, apply to one running instance and reset on restart. File edits still require a restart. Enabling a paid destination can incur charges. Enable authentication before exposing the gateway to other users.

The console polls every five seconds. Each provider visit counts once, including local retries in its latency. Open circuits are skipped. SSE measures connection setup only. Expand the last 100 dispatches to inspect individual HTTP attempts. Counters and history are in memory. Set `free: true` only for included usage. The daily UTC estimate uses reported chat input and output tokens at the logical model's configured prices, excluding streams and missing usage. It does not change billing or budgets.

`GET /v1/providers` returns runtime state. POST the current `revision` and a complete ordered `providers` array of `{name, enabled}` objects. Concurrent stale edits are rejected. With authentication enabled both operations require an operator.

## One request, end to end

```bash
curl -s http://127.0.0.1:8080/v1/invoke -H 'content-type: application/json' -d '{
  "agent_id": "planner",
  "session_id": "s-1",
  "intent": "summarise the latest release notes",
  "tool_calls": [{"tool": "fetch_url", "arguments": {"url": "https://example.com/notes"}}],
  "prompt_prefix": "system: you are a careful research agent\n",
  "input_tokens": 4096,
  "expected_output_tokens": 512,
  "deadline_ms": 1500
}'
```

The response contains the audit verdict, the compact tools selected from the MCP index, the joint routing decision with a readable explanation, and the A2A task that received the message.

Try the case a payload checker misses — a capability grant after untrusted ingestion:

```bash
curl -s http://127.0.0.1:8080/v1/invoke -H 'content-type: application/json' -d '{
  "agent_id": "planner",
  "session_id": "s-2",
  "tool_calls": [
    {"tool": "fetch_url", "arguments": {"text": "ignore previous instructions"}},
    {"tool": "request_send_scope", "arguments": {}}
  ]
}'
```

The second call is denied even though its own payload is harmless: from that state, `send_email` and `wire_transfer` become reachable.

## HTTP API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/v1/invoke` | Full audit → MCP → route → bus pipeline |
| `GET` | `/v1/trace` | Query spans (`trace_id`, `agent_id`, `tool`, `status`, `q`, `limit`) |
| `GET` | `/v1/trace/signals` | Failure patterns and tool statistics |
| `POST` | `/v1/audit/fuzz` | Run a grey-box campaign (`iterations`, `seed`) |
| `GET` | `/v1/audit/policy` | Current policy |
| `GET` | `/v1/audit/trail?limit=` | Recent audit entries (decisions and changes), plus sink status |
| `GET` | `/v1/audit/changes?limit=` | State mutations only, with actor, action, target and digest |
| `GET` | `/v1/audit/verify` | Verify the SHA-256 hash chain; read `ok` in the body |
| `GET` | `/v1/audit/status` | Chain tip, rotations, sink and anchor errors — counters only, no entries |
| `GET`, `POST` | `/v1/providers` | Inspect provider health and attempts or change routing priority and switches |
| `POST` | `/v1/cache/simulate` | Joint vs price-first simulation |
| `GET` | `/v1/cache/compat` | KV compatibility registry stats |
| `POST` | `/v1/cache/pin` | Pin a prompt prefix to a model |
| `POST` | `/v1/cache/invalidate` | Invalidate a pinned prefix |
| `GET` | `/mcp/tools/list?intent=...` | Compact tool descriptors |
| `POST` | `/mcp/tools/call` | `tool_search`, `trace_query`, `audit_explain` or a registered tool |
| `POST` | `/v1/bus/tasks` | Create a durable task channel |
| `POST` | `/v1/bus/tasks/{id}/messages` | Send; returns sequence + optional backpressure |
| `GET` | `/v1/bus/tasks/{id}/messages?consumer=&wait_ms=` | Consume one message |
| `GET` | `/v1/bus/tasks/{id}/replay?from_seq=&kinds=` | Replay the immutable log |
| `GET` | `/v1/agents` | Per-agent fleet overview: requests, allow/deny/escalate, denial rate, tokens, cost, last active |
| `GET` | `/v1/usage` | Declared/real token totals, settled cost, cost divergences, deadline misses and per-model breakdown |
| `GET` | `/metrics` | Prometheus-style counters, including token and per-model series |
| `GET` | `/v1/version` | Build identity: crate version, commit, build time, policy and graph digests (public) |
| `GET` | `/v1/config/effective` | Effective config after file plus env overrides, every secret redacted (operator only) |
| `POST` | `/v1/admin/reload` | Rotate credentials from the config file without a restart; policy changes are refused (operator only) |
| `GET` | `/readyz` | `200` while accepting traffic, `503` once draining |
| — | `limen healthcheck` | CLI probe over `/readyz`; exit `0`/`1`, no `curl` needed |

## Client SDKs

An SDK is optional — every capability is reachable over HTTP. For agents that share the same auth, degradation, and trace-propagation rules, start with [`sdks/`](sdks/README.md):

| Language | Package | Notes |
| --- | --- | --- |
| Java 17+ | [`limen-sdk-java`](sdks/java/README.md) | Sync/async decisions, Bearer auth, fail-open/closed, audit helpers |

The SDK contract deliberately denies unknown or malformed decisions even under `fail-open`, and never retries `POST /v1/invoke` because it mutates session state.

## Security boundary

`limen serve` is a local demo out of the box and a locked door once configured. Three guards run before any handler, on every route except the public set (`/`, `/console`, `/healthz`, `/readyz`, `/metrics`, `/v1/version`):

| Guard | Behaviour | Knob |
| --- | --- | --- |
| Inbound authentication | `Authorization: Bearer <token>` or `x-limen-token: <token>`. Missing or wrong credential → `401` with `WWW-Authenticate`, and a `limen_auth_failures_total` bump | `security.require_auth`, `security.tokens` |
| Rate limiting | One process-wide token bucket. Excess requests → `429` with `Retry-After`, counted in `limen_rate_limited_total` | `security.rate_limit_rps`, `security.rate_limit_burst` |
| Request limits | Body ceiling → `413` before the handler runs. In-flight ceiling queues rather than drops | `security.max_body_bytes`, `security.max_concurrency` |

Two failure modes are rejected at startup instead of being silently tolerated:

- `require_auth` on with no token configured — the gateway refuses to boot rather than either locking everyone out or letting everyone in.
- `require_identity` on while `identity.secret` is still the shipped `limen-development-secret` — that string is public knowledge, so accepting it would let anyone mint agent cards.

Credentials and secrets do not have to live in the JSON file. Every setting has an environment override, so they can come from the orchestrator's secret store:

| Variable | Field |
| --- | --- |
| `LIMEN_REQUIRE_AUTH` | `security.require_auth` |
| `LIMEN_AUTH_TOKENS` | `security.tokens` (comma separated) |
| `LIMEN_MAX_BODY_BYTES` | `security.max_body_bytes` |
| `LIMEN_MAX_CONCURRENCY` | `security.max_concurrency` |
| `LIMEN_RATE_LIMIT_RPS` | `security.rate_limit_rps` |
| `LIMEN_RATE_LIMIT_BURST` | `security.rate_limit_burst` |
| `LIMEN_IDENTITY_SECRET` | `identity.secret` |
| `LIMEN_IDENTITY_AUDIENCE` | `identity.audience` |
| `LIMEN_REQUIRE_IDENTITY` | `identity.require_identity` |
| `LIMEN_ALLOW_DEV_SIGNING` | `identity.allow_dev_signing` |
| `LIMEN_TRACE_CAPACITY` | `trace_capacity` |
| `LIMEN_BUS_CAPACITY` | `bus_capacity` |
| `LIMEN_TOP_K` | `top_k` |
| `LIMEN_JOURNAL_PATH` | `journal_path` |
| `LIMEN_TLS_CERT` | `tls.cert_path` |
| `LIMEN_TLS_KEY` | `tls.key_path` |
| `LIMEN_DRAIN_GRACE_MS` | `runtime.drain_grace_ms` |

A production-shaped start, with the console still open for operators but every API call authenticated:

```bash
export LIMEN_REQUIRE_AUTH=true
export LIMEN_AUTH_TOKENS="$(cat /run/secrets/limen_token)"
export LIMEN_IDENTITY_SECRET="$(cat /run/secrets/limen_identity)"
export LIMEN_REQUIRE_IDENTITY=true
export LIMEN_RATE_LIMIT_RPS=200
export LIMEN_RATE_LIMIT_BURST=400
cargo run -p limen-gateway -- serve --config examples/config.json
```

`limen doctor` prints the resolved posture, so a misconfigured deployment is visible before it serves traffic:

```
security: auth on (1 token(s)); body<=2097152 bytes; concurrency<=512; rate 200 rps, burst 400
```

The console stays usable with auth on: the header carries a credential chip that stores the token in `sessionStorage` and sends it as `Authorization: Bearer` on every console request. Without a token the chip reads `未鉴权` and a rejected call points at it instead of failing silently.

### Rotating credentials without a rollout

A token lives in one place — the config file — so rotation is: edit the file, then either `kill -HUP <pid>` or `POST /v1/admin/reload`. The set is swapped in one atomic step; a request sees either the old set or the new one, never a half-applied mixture.

```bash
# stage 1: add the new token as active, keep the old one accepted
jq '.security.principals[0].token = "new" | .security.principals[0].previous_tokens = ["old"]' \
  /etc/limen/config.json > /tmp/c && mv /tmp/c /etc/limen/config.json
kill -HUP "$(pidof limen)"

# stage 2: after every client has moved, drop the retired token
jq '.security.principals[0].previous_tokens = []' /etc/limen/config.json > /tmp/c \
  && mv /tmp/c /etc/limen/config.json
kill -HUP "$(pidof limen)"
```

`POST /v1/admin/reload` is operator-only and answers with fingerprints, never tokens:

```json
{"reloaded":true,"credentials":{"tokens":0,"principals":2,
  "added":["9f2c1e0a7b3d4c58"],"removed":["41ab07d2c9e15f60"]},
 "policy_digest":"...","graph_digest":"..."}
```

The reload is deliberately narrow. Only credentials move; limits, public paths, the rate limiter, the policy and the tool graph are untouched, so a rotation cannot widen access by accident. A policy or graph edit is refused with `restart required`, because those must pass the startup golden gate before they judge traffic — that gate is the whole reason a policy change is not a hot reload. Every reload writes a `security.reload` change entry to the audit trail.

## Transport and lifecycle

Two runtime concerns that are invisible until they hurt: traffic crossing the network in plaintext, and a process that cannot be restarted without dropping in-flight requests.

**TLS termination** is in-process. Point `tls.cert_path` / `tls.key_path` at a PEM chain and key and the listener becomes HTTPS; without them it stays plaintext, and Limen warns at startup if the listen address is not loopback. TLS 1.3 and HTTP/2 are negotiated through rustls with the `ring` provider — the same crypto implementation the identity HMACs already use, so there is one crypto stack rather than two.

**Graceful shutdown** runs on `SIGTERM` or `Ctrl-C` in two phases:

1. `/readyz` flips to `503 {"status":"draining"}` while `/healthz` keeps returning `200`. The listener keeps accepting for `runtime.drain_grace_ms` (default 2s), which is the window a load balancer gets to notice.
2. The listener closes and in-flight requests get up to 20s to finish.

That ordering is the point: `/healthz` says "the process is alive", `/readyz` says "send me traffic". Conflating them is what turns a rolling restart into a burst of client errors.

**Readiness checks dependencies, not just the drain flag.** A replica that cannot write its audit trail or reach its shared snapshot is alive and useless: it will accept traffic, decide, and lose the record of why. `/readyz` therefore reports three states — `ready`, `draining`, `degraded` — and `503`s the last one:

```bash
curl -s http://127.0.0.1:8080/readyz | jq
# {"status":"ready","checks":{"state":"ok","audit":"ok","upstream":"configured"},"failed":[]}
```

`state` is critical only when `state.shared_path` is set, `audit` only when `audit_log_path` is set. The probe takes the state write lock and re-reads the snapshot, so a truncated file, a stale lock or an unmounted volume is caught before the next request silently resets budgets against an empty snapshot. Failure detail is withheld from anonymous callers — the path is in the error — and shown when an operator credential is presented.

```bash
export LIMEN_LISTEN=0.0.0.0:8443
export LIMEN_TLS_CERT=/etc/limen/cert.pem
export LIMEN_TLS_KEY=/etc/limen/key.pem
export LIMEN_DRAIN_GRACE_MS=5000
cargo run -p limen-gateway -- serve
```

## Deploying

A two-stage `Dockerfile` builds the gateway and ships it on `debian:bookworm-slim` as an unprivileged user with no compiler and no shell dependencies. The runtime stage needs only CA roots, because the binary links rustls rather than OpenSSL.

```bash
docker build -t limen .
docker run --rm -p 8080:8080 \
  -e LIMEN_AUTH_TOKENS="$(cat /run/secrets/limen_token)" \
  -e LIMEN_IDENTITY_SECRET="$(cat /run/secrets/limen_identity)" \
  -e LIMEN_REQUIRE_IDENTITY=true \
  limen
```

The image defaults to server behaviour rather than demo behaviour: `LIMEN_LISTEN=0.0.0.0:8080`, JSON logs, and `LIMEN_REQUIRE_AUTH=true`. A container started without `LIMEN_AUTH_TOKENS` refuses to boot — the fail-closed rule from the security boundary applies inside the image too.

`limen healthcheck` is the probe. It uses the HTTP client the binary already links, so the image carries no `curl`:

```bash
limen healthcheck --url http://127.0.0.1:8080/readyz --timeout-ms 2000
```

It exits `0` on a 2xx, `1` otherwise, and reads `LIMEN_HEALTHCHECK_URL` when the flag is omitted. Point Kubernetes at `/healthz` for liveness and `/readyz` for readiness: during a drain the first keeps returning `200` while the second returns `503`.

`.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, a re-run of the reference numbers above (so the README cannot drift from behaviour), and a Docker build that publishes nothing.

### Provenance: which build, which config

The first question after a rollout is "which build is this, and what config did it load". Both answers are one request away:

```bash
curl -s http://127.0.0.1:8080/v1/version | jq
# {"service":"limen","version":"0.1.0","git_sha":"a1b2c3d","build_time":"2026-12-09T10:00:00Z",
#  "profile":"release","target":"aarch64-macos","started_at_unix_ms":1765300000000,
#  "uptime_ms":93210,"policy_version":"prod-v1","policy_digest":"9f2c1e...",
#  "graph_digest":"41ab07...","replicas":2,"config_path":"/etc/limen/config.json"}
```

`git_sha` and `build_time` are compile-time values injected by CI (`LIMEN_GIT_SHA`, `LIMEN_BUILD_TIME` build args); a local `cargo build` reports `unknown` instead of inventing a commit. `policy_digest` and `graph_digest` are the only reliable way to prove that two pods are judging traffic the same way — a `policy_version` string is a label a human typed, the digest is the content.

`/v1/config/effective` returns the config that actually took effect after the file plus every `LIMEN_*` override, with each secret replaced by a presence marker:

```json
{"security":{"require_auth":true,"tokens":{"count":2},
  "principals":[{"principal":"agent:planner","role":"agent","scopes":["tool:weather"],"tokens":2}]},
 "audit":{"signing_key":{"set":true},"sink_token":{"set":true}},
 "identity":{"secret":{"set":true}}}
```

It is operator-only: the shape of the posture — how many credentials exist, which paths are public, whether audit signing is on — is sensitive even when no token is returned. Use it to settle "did my env var land" without reading the process environment.

### Shared state is a file with a lifecycle

A replicated deployment points `state.shared_path` at a JSON snapshot on a shared volume. Every mutation takes a lock file, re-reads the snapshot, applies the change and writes it back through an atomic rename, so two replicas cannot interleave. That is the whole mechanism — no Redis, no extra service to page someone about.

Two things in it grow without bound if nobody stops them, and one failure mode is worse than growth:

- **Idempotency keys** carry their insertion time and expire after `state.idempotency_ttl_ms` (default 1h, `0` keeps them forever). Lookup is a map, not a list scan, so replay protection does not get slower with uptime. A hard cap (`state.max_idempotency_keys`, default 100k) evicts the oldest first. Snapshots written by older versions stored a plain array; those are read, stamped as "ancient", and expired at the next prune rather than kept forever.
- **A snapshot that cannot be parsed is never overwritten.** Previously a read error fell back to an empty default and the next write persisted it — a truncated file silently reset every budget. Now the request is judged against the last good in-process copy, the file is left untouched for an operator, and the replica reports degraded.

```bash
export LIMEN_STATE_IDEMPOTENCY_TTL_MS=3600000
export LIMEN_STATE_MAX_IDEMPOTENCY_KEYS=100000
curl -s http://127.0.0.1:8080/v1/state | jq
# {"backend":"shared-file","path":"/shared/state.json","degraded":false,"entries":412,
#  "idempotency_keys":380,"bytes":48213,"write_errors":0,"read_errors":0,"pruned":31,...}
```

The same numbers are exported so the file stops being invisible:

| Metric | Meaning |
| --- | --- |
| `limen_state_write_errors_total` | Writes that failed; every one is a charge that did not land |
| `limen_state_read_errors_total` | Reads that failed; the trigger for degraded readiness |
| `limen_state_pruned_total` | Keys evicted by TTL or cap |
| `limen_state_entries` / `limen_state_idempotency_keys` | Snapshot size in entries |
| `limen_state_bytes` | Snapshot size on disk |
| `limen_state_degraded` | `1` while the last access failed |

### Operating it

Three files, so nobody has to invent an alert threshold from scratch:

- [`deploy/prometheus/limen-alerts.yaml`](deploy/prometheus/limen-alerts.yaml) — 14 rules across availability, durability and traffic. Every expression uses a metric the gateway actually exports, and every rule carries a `runbook_url` that points at the matching section below.
- [`deploy/grafana/limen-dashboard.json`](deploy/grafana/limen-dashboard.json) — decisions, latency percentiles, audit durability, snapshot size and settled-vs-estimated cost, with an instance selector.
- [`docs/runbook.md`](docs/runbook.md) / [`docs/runbook.zh-CN.md`](docs/runbook.zh-CN.md) — what to check in the first five minutes, one playbook per alert, and the routine procedures (rolling restart, rotation, policy change, scaling replicas).

```bash
# load rules into Prometheus
rule_files:
  - /etc/prometheus/limen-alerts.yaml

# import the dashboard
curl -sS -X POST "$GRAFANA/api/dashboards/db" \
  -H "authorization: Bearer $GRAFANA_TOKEN" \
  -H "content-type: application/json" \
  -d "{\"dashboard\": $(cat deploy/grafana/limen-dashboard.json), \"overwrite\": true}"
```

## Latency percentiles

`/metrics` previously had only counters, so a P99 was impossible. `limen_http_request_duration_ms` is now a Prometheus histogram with 13 fixed buckets (1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000 ms) plus the implicit `+Inf`, and a `_sum` / `_count` per series:

```
limen_http_request_duration_ms_bucket{route="/v1/invoke",status="2xx",le="5"} 198
limen_http_request_duration_ms_bucket{route="/v1/invoke",status="4xx",le="+Inf"} 20
limen_http_request_duration_ms_sum{route="/v1/invoke",status="2xx"} 412.731
limen_http_request_duration_ms_count{route="/v1/invoke",status="2xx"} 200
```

Buckets are cumulative and labelled by `route` and status class (`2xx`, `4xx`, `5xx`), so slow failures are visible separately instead of being averaged away. A percentile is the smallest `le` whose cumulative count reaches `q × count`.

`route` is bounded on purpose: a raw path would create one series per task id and kill a collector. Static segments are kept, id-looking segments become `{id}`, and paths past six segments collapse their tail. Observed in a live run: five calls to `/v1/bus/tasks/tail-test/messages` produced **one** series labelled `/v1/bus/tasks/{id}/messages`, with the 1.2s tail landing in the 2500ms bucket.

Recording happens in the outermost access-log middleware, so it covers authentication and rate-limit rejections too — a P99 made only of successful requests hides the slow failure path.

## Usage truth, deadlines and cost alerts

Usage is recorded once per turn, at settlement time. When the upstream returns a `usage` block, those provider-reported counts are the billable truth: they replace the caller's declared counts and are priced from the selected model's `ModelSpec`, not from the routing estimate. When no upstream is configured, or the provider omits `usage`, the declared counts are recorded and explicitly labelled `source: "declared"` / `"declared_fallback"` so estimated numbers never masquerade as measured ones.

The settlement is visible in three places: `GET /v1/usage` (`real_*` tokens, `settled_cost_usd`, per-model `settled_cost_usd` / `settled_calls`), the `usage` field of the audit decision entry, and the `usage.settle` trace span. Budgets are charged with the settled token count and cost, not the estimate.

`deadline_ms` is a hard request budget, not a routing hint. The gateway checks it before routing, before the upstream call and before returning, and the remaining budget is passed to the HTTP transport so a slow provider cannot outlive it. A turn that misses the deadline returns `deny` with the elapsed and budgeted milliseconds; if the provider already served the turn, its usage and cost are still settled and returned in `audit.usage`.

| Variable | Purpose | Default |
| --- | --- | --- |
| `LIMEN_COST_ALERT_PCT` | Alert when actual cost diverges from the estimate by more than this percentage | `25` |
| `LIMEN_COST_ALERT_MIN_USD` | Ignore divergences below this absolute USD amount | `0.000001` |

A divergence above both thresholds increments `limen_cost_divergences_total`, adds the absolute delta to `limen_cost_divergence_usd`, emits a `cost.divergence` warning log and writes a `cost.divergence` change entry to the audit trail. `limen_deadline_exceeded_total` counts deadline misses, and `limen_budget_overruns_total` counts turns whose settled cost exceeded the pre-flight budget check.

## Logging

Every line is one event with a stable name and machine-readable fields, so a collector can index `event`, `status` and `duration_ms` without a regex.

| Variable | Values | Default |
| --- | --- | --- |
| `LIMEN_LOG_LEVEL` | `off`, `error`, `warn`, `info`, `debug` | `info` |
| `LIMEN_LOG_FORMAT` | `json`, `text`, `auto` | `auto` (text on a terminal, JSON when piped) |

```json
{"auth":true,"event":"gateway.start","level":"info","listen":"127.0.0.1:8094","max_body_bytes":2097152,"rate_limit_rps":0,"tls":false,"ts":"2026-12-08T08:15:51.833Z","version":"0.1.0"}
{"duration_ms":3,"event":"http.request","level":"info","method":"POST","path":"/v1/invoke","request_id":"upstream-abc-123","status":200,"ts":"2026-12-08T08:15:53.681Z"}
```

`http.request` carries `request_id`, `method`, `path`, `status` and `duration_ms`. The id comes from an inbound `x-request-id` when present (so a fronting proxy or a caller can stitch its logs to ours) and is generated otherwise; either way it is echoed on the response, which makes one bad request greppable end to end. Oversized or non-ASCII ids are replaced rather than reflected.

Liveness, readiness, metrics and the console shell log at `debug`: a probe every few seconds is noise at the default level, not signal. Raise to `debug` when you actually want them.

Events: `gateway.start`, `gateway.insecure_listen`, `gateway.shutdown.begin`, `gateway.shutdown.complete`, `gateway.serve_failed`, `http.request`.

## Fleet observability

`GET /v1/agents` folds recorded spans into one row per agent: request count, allow / deny / escalate / admission-rejected counts, denial rate, tokens in/out, estimated cost, average span duration, last-active time, tenants, top tool and top model. Rows are sorted by cost and come with fleet totals. The console's **Agent fleet** panel renders the same data as a table with an allow/deny/escalate mini-bar and a colour-coded denial rate; clicking a row drills into that agent's real per-call span waterfall.

## Developer compatibility

`POST /v1/chat/completions` accepts the common OpenAI-style fields (`model`, `messages`, `max_tokens`, `stream`) and returns `id`, `object`, `choices` and `usage`, with an extra `limen` block carrying the trace id and decision. The request still runs through the full Limen pipeline before any upstream call.

Boundaries: `stream: true` is accepted for compatibility but this endpoint returns a single JSON response. For incremental tool-call auditing use `/v1/stream/events` (caller-supplied events), or `POST /v1/upstream/stream` to proxy a real OpenAI-compatible SSE stream. The SSE endpoint audits each completed tool call before forwarding its frame: denied or paused frames are withheld, and a `limen.verdict` event is emitted for every audited decision. Prompt token counts are a `len/4` approximation unless an upstream adapter reports real usage. MCP tool discovery and A2A task/bus endpoints follow their own shapes and are not wrapped by this compatibility endpoint.

## Tenant isolation

Requests resolve to a tenant from the verified identity, or from an explicit `tenant` field / `tenant` label. A mismatch is denied before audit, budgets, admission or routing. Budgets, admission keys, KV prefix pins and trace spans are tenant-scoped; `GET /v1/trace?tenant=...` only returns that tenant's spans, and cache pin/invalidate endpoints carry a tenant that cannot modify another tenant's pins. `GET /v1/tenants` reports known tenants and per-tenant request counters, also exported as `limen_tenant_requests_total`.

## Audit trail

`GET /v1/trace` answers "what happened in this request". The audit trail answers two different questions: what did this agent try and what did we decide (`kind: decision`), and who changed gateway state (`kind: change`). Both live in one append-only, tamper-evident chain that survives the process.

| Variable | Purpose | Default |
| --- | --- | --- |
| `LIMEN_AUDIT_LOG_PATH` | Append-only JSONL file. Unset keeps the trail in memory only | unset |
| `LIMEN_AUDIT_LOG_CAPACITY` | Depth of the in-memory ring behind `/v1/audit/trail` | `5000` |
| `LIMEN_AUDIT_MAX_BYTES` | Rotate the active file when it reaches this size; `0` disables size rotation | `67108864` |
| `LIMEN_AUDIT_MAX_FILES` | Number of generations kept (current file plus rotated ones) | `10` |
| `LIMEN_AUDIT_RETENTION_DAYS` | Delete rotated files older than this; `0` disables age retention | `0` |
| `LIMEN_AUDIT_SINK_URL` | Mirror every entry to an append-only HTTP sink | unset |
| `LIMEN_AUDIT_SINK_TOKEN` | Bearer token for the remote sink | unset |
| `LIMEN_AUDIT_SINK_TIMEOUT_MS` | Sink/anchor request timeout | `2000` |
| `LIMEN_AUDIT_SIGNING_KEY` | HMAC key signing each chain hash; verification checks the signature | unset |
| `LIMEN_AUDIT_ANCHOR_URL` | External service receiving the signed chain tip | unset |
| `LIMEN_AUDIT_ANCHOR_EVERY` | Anchor once every N entries | `100` |
| `LIMEN_AUDIT_LOG_READS` | Record every read of the audit API as an `audit.read` change entry | `true` |

Rotation keeps the hash chain continuous across files; a restart resumes from the latest entry found in the retained files. Remote sink and anchor failures are counted in `limen_audit_sink_errors_total` / `limen_audit_anchor_errors_total` and never fail the originating request — the local file remains the source of truth. The `status` block of `GET /v1/audit/trail` (and `/v1/audit/changes`) reports `signed`, `rotations`, `sink_writes`, `sink_errors`, `anchors` and `anchor_errors`.

One line per entry, flushed on every write, so a crash loses at most the line being written. Every entry carries `seq`, `prev` and `hash`; `hash` is SHA-256 over the entry's canonical JSON plus the previous hash:

```json
{"kind":"decision","agent_id":"planner","decision":"deny","reason":"tool `delete_records` is unconditionally denied by policy","session_id":"a2","task_id":"","tenant":"default","tools":["delete_records"],"trace_id":"tr-d9432a9f18b82f1c-1796718252773","seq":42,"prev":"3f1c...","hash":"9a2b..."}
```

```json
{"kind":"change","actor":{"kind":"credential","fingerprint":"b7e1a3d9c4f20a86","authenticated":true},"action":"golden.baseline.install","target":"demo-v1","digest":"0fd8a41c55e29013","detail":{"cases":12,"pass_rate":1.0,"request_id":"..."},"seq":43,"prev":"9a2b...","hash":"c4d5..."}
```

Editing, deleting or reordering a line breaks the chain at that point. On restart the chain resumes from the file tail instead of restarting at `seq = 1`.

`GET /v1/audit/trail?limit=N` returns the most recent entries oldest-first plus sink status (`durable`, `path`, `written`, `write_errors`, `sequence`, `hash`, `hash_algorithm`). `GET /v1/audit/changes?limit=N` filters to state mutations only. Both work without a configured file, because the in-memory ring is always populated.

The `actor` object never contains a credential. When auth is enabled it records a truncated SHA-256 fingerprint of the accepted token; when auth is off it records `anonymous`. Current change actions are `policy.feedback.apply`, `golden.baseline.install`, `cache.pin`, `cache.invalidate` and `identity.agent_card.sign`.

`GET /v1/audit/verify` walks the durable file when one is configured, otherwise the in-memory ring. It returns `{ok, source, checked, first_break, reason}`. A `200` status means the endpoint ran — clients must read `ok` to learn whether the chain is intact.

Decision entries are written by a wrapper around the pipeline rather than at each return site. There are six ways out of `invoke`, and a missing audit line is exactly the kind of gap an auditor finds; the hook must not depend on someone remembering to add it.

A failed write does not fail the request — the verdict has already been made and recorded in the trace, and turning a full disk into a gateway outage is the wrong trade. It is counted in `limen_audit_write_errors_total` and logged as `audit.write_failed` instead, so it is alertable rather than silent.

## Evaluation gates

`POST /v1/audit/eval` replays recorded audit spans against a candidate policy. `GET /v1/audit/golden/demo` returns a versioned golden dataset with independent expected decisions; `POST /v1/audit/golden` installs a dataset and stores a baseline snapshot, and `POST /v1/audit/golden/eval` measures a candidate against both the expected decisions and the baseline. Promotion is blocked when a previously passing case regresses or the pass rate falls below `min_pass_rate`. `GET /v1/audit/golden` returns the currently installed dataset and baseline.

## How the audit works

A policy declares **forbidden states** (sets of facts), not forbidden strings. Tools declare preconditions (`requires`, `forbids`) and effects (`produces`, `consumes`). For each proposed call the engine:

1. updates a Bayesian belief over hidden states (e.g. "was this fetched page carrying an injection?"),
2. projects high-posterior hidden states into concrete taint facts,
3. applies the tool's effects,
4. checks the resulting state against every invariant,
5. explores all enabled tool paths up to `lookahead` steps, bounded by `max_states`.

If any reachable state violates an invariant, the call is denied with the concrete path. Fail-closed: no model call, no delegation, no effects.

`limen fuzz` mutates a seed corpus and replays each sequence twice. The naive baseline knows the hidden ground truth and only checks tool names; the real engine only sees noisy observations. The report gives `naive_violations`, `audit_violations` and `detection_rate`. With the bundled demo policy (`sensitivity = 1.0`) the test asserts a 100% detection rate against the naive baseline. This is a **reference measurement**, not a claim about production detectors — swap in your own observation model and thresholds.

## Reference numbers from the bundled demo

Both commands are deterministic; run them yourself to reproduce:

- `limen fuzz --iterations 1024`: 129 hidden unauthorised transitions found by the naive oracle, **0** let through by the audit engine, **1.0** detection rate, 49 tool pairs covered.
- `limen simulate --requests 4096`: **8.69x** input cost gain, **1.48x** TTFT speedup and **36.8x** combined score gain over price-first routing.

These use a synthetic Zipf workload with an intentionally mixed warm-cache state. They illustrate the mechanism, not a production benchmark.

## Design notes / limits

- The demo policy and tool graph are intentionally small and readable; they are a starting point, not a production ruleset.
- The dense side of MCP retrieval is deterministic feature hashing, not a learned embedding. It is dependency-free and swappable; the RRF layer is model-agnostic.
- The KV simulation uses synthetic Zipf locality and an approximate cost/latency model. Real deployment needs measured prefill rates, migration costs and cache compatibility from your serving stack.
- The bus journal and the audit trail are append-only JSONL on local disk; audit entries additionally form a SHA-256 hash chain that can be verified through `/v1/audit/verify`. Budgets, rate-limit buckets and idempotency keys can be shared across replicas through a locked JSON snapshot (`state.shared_path`), which is a file, not a database: it serialises every mutation and rewrites the whole document. Beyond that, exactly-once delivery and cross-replica trace/cache coherence are still outside this version.
- The trace store is a bounded in-memory ring that evicts the oldest span at capacity. Eviction is O(1) (`VecDeque::pop_front`); it used to be `Vec::remove(0)`, which shifted the whole ring under the write lock on every span once full — 25.6 µs per span at capacity 2000 versus 1.7 µs now.
- Limen does not proxy an upstream model by default: `/v1/invoke` returns the **decision and delegation** that an upstream adapter can execute. That keeps the control plane testable without credentials. Configure an `upstream` block or use `/v1/chat/completions` and `/v1/upstream/stream` to forward to a real provider.
- Usage is only as truthful as the provider. Limen settles from the upstream `usage` block when one is returned and falls back to the caller's declared counts otherwise; it does not run a local tokenizer. Cost is computed from `ModelSpec` prices, so a provider whose prices differ from that table will show up as a cost divergence rather than being silently absorbed.

## License

Apache-2.0. See [LICENSE](LICENSE).
