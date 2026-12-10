# Limen runbook

What to do when an alert fires, and what to check before you change anything.

Every command below assumes the gateway is reachable at `$LIMEN` (for example
`http://127.0.0.1:8080`) and that you hold an operator credential in `$TOKEN`.

```bash
export LIMEN=http://127.0.0.1:8080
export TOKEN="$(cat /run/secrets/limen_operator_token)"
alias lc='curl -sS -H "authorization: Bearer $TOKEN"'
```

## First five minutes

Run these four before touching policy. They separate "the process is broken" from
"the process is fine and the environment is not".

```bash
lc $LIMEN/readyz | jq            # status + per-dependency checks
lc $LIMEN/v1/version | jq        # which build, which policy/graph digest
lc $LIMEN/v1/state | jq          # shared snapshot health
lc $LIMEN/v1/audit/status | jq   # chain tip, sink/anchor/rotation counters
```

`/readyz` returning `degraded` with an operator token shows the reason inline; an
anonymous probe only says which dependency failed.

## Alerts

### LimenDown

1. Is the process alive? `docker ps` / `kubectl get pod` — check the restart count.
2. Read the last 50 log lines. A startup failure is almost always config
   validation: missing credential with `LIMEN_REQUIRE_AUTH=true`, a TLS path that
   does not exist, `state.replicas > 1` without `state.shared_path`, or a golden
   gate that rejected the policy.
3. If it restarted repeatedly, the audit chain resumes from the file tail. Verify
   with `lc $LIMEN/v1/audit/verify` once it is back — a broken chain means someone
   edited the file, not that the restart caused it.

### LimenNotReady

The snapshot cannot be read or written, so `/readyz` returns `503`.

1. `lc $LIMEN/v1/state | jq` — `degraded: true`, plus `read_errors` or
   `write_errors`.
2. Check the volume: is `state.shared_path` on a mounted filesystem with free
   space? Is a stale `*.lock` file younger than `state.lock_timeout_ms`? The lock
   is reclaimed automatically once it ages past that timeout.
3. Do **not** delete the snapshot to "reset" it. A file that does not parse is
   left untouched on purpose; if it is genuinely corrupt, move it aside
   (`mv state.json state.json.broken-$(date +%s)`) and restart. Budgets restart
   from zero — that is a decision for the owner of the spend, not for whoever is
   on call.

### LimenAuditWriteFailures

The gateway is deciding traffic and failing to record it. It keeps serving by
design; that is exactly why this is critical.

1. `lc $LIMEN/v1/audit/status | jq` — `write_errors`, `durable`, `path`.
2. Check disk space and permissions on the audit directory. Rotation needs to
   create a new file, so a directory that is writable but full fails here.
3. If the volume is gone, the fastest safe move is to restore the mount. Do not
   point `audit_log_path` at a fresh file without recording why: the chain will
   start over, and the gap is what an auditor will ask about.
4. Note the time window in the incident. Everything decided in it has no durable
   record.

### LimenAuditSinkFailures

Local writes succeed; the remote copy is behind.

1. `curl -v -X POST "$SINK_URL" -H "authorization: Bearer $SINK_TOKEN" -d '{}'` —
   distinguish auth failure (401) from endpoint failure (5xx/timeout).
2. Check `LIMEN_AUDIT_SINK_TIMEOUT_MS`. A slow sink shows up as sink errors, not
   as request latency, because replication is off the request path.
3. The local trail is still authoritative; the gap closes only for entries
   written while the sink was down. Decide with compliance whether that gap needs
   a manual export.

### LimenAuditAnchorFailures

The chain tip is not reaching the external anchor.

1. Verify the chain itself first: `lc $LIMEN/v1/audit/verify | jq`. `ok: true`
   means the trail is intact and only the anchor is behind.
2. `LIMEN_AUDIT_ANCHOR_EVERY` controls how often a tip is published; a low
   traffic deployment may simply not have reached the next boundary.
3. Re-publish the current tip once the anchor is reachable again.

### LimenStateWriteFailures

1. Same volume checks as `LimenNotReady`, but the replica is still serving.
2. Every failed write is a budget charge or rate-limit token that did not land.
   With more than one replica, limits are being under-enforced for that window —
   worth stating in the incident, not worth silently "fixing" by resetting state.

### LimenStateFileGrowth

1. `lc $LIMEN/v1/state | jq '{bytes, entries, idempotency_keys, pruned}'`.
2. Growth with `pruned` flat means the cap is too high for the traffic: lower
   `LIMEN_STATE_MAX_IDEMPOTENCY_KEYS`, or shorten
   `LIMEN_STATE_IDEMPOTENCY_TTL_MS` if clients retry within minutes, not hours.
3. Every mutation rewrites the whole file under a lock, so size is also a latency
   problem. Treat 50 MiB as the point to act, not the point to panic.

### LimenErrorRateHigh

Errors are internal failures, not denials.

1. `lc $LIMEN/metrics | grep '^limen_errors_total'` and read the logs for
   `event` values at error level.
2. Common causes: upstream provider returning 5xx past the breaker threshold,
   audit disk full, state lock timeouts under load.
3. If the upstream is the cause, the circuit breaker is already open and requests
   fail fast — confirm with `upstream` in `/readyz` and the provider status page.

### LimenP99LatencyHigh

1. Compare p50 and p99 in the dashboard. A p99-only spike with a flat p50 is a
   queue: the state lock, or the audit writer.
2. `limen_state_write_errors_total` and `limen_audit_write_errors_total` moving
   together with latency usually means the disk is the bottleneck.
3. Check the upstream: `deadline_ms` cuts the call, so a slow provider shows up as
   `limen_deadline_exceeded_total`, not as latency. Latency growth without
   deadline misses is on the gateway's own path.

### LimenAuthFailureSpike

1. Was there a rotation in the last hour? `lc "$LIMEN/v1/audit/changes?limit=20" |
   jq` and look for `security.reload`.
2. A client still sending the retired token is the usual cause: keep the old token
   in `previous_tokens`, reload, let the client move, then drop it.
3. No recent rotation and failures from one source: treat as probing. The gateway
   counts them in `limen_auth_failures_total` and never logs the presented value.

### LimenDenyRateHigh

1. `lc "$LIMEN/v1/audit/changes?limit=20" | jq` — did a policy or tool-graph change
   land with a restart?
2. `lc $LIMEN/v1/agents | jq` — one agent with a high denial rate is a misconfigured
   client (wrong scope, tool not in the graph); every agent at once is a policy
   problem.
3. Read the reason on a sample: `lc "$LIMEN/v1/audit/trail?limit=5" | jq '.entries[]
   | {decision, reason}'`. Loosening policy to clear an alert is how an execution
   boundary stops being one.

### LimenCostDivergence

1. `lc $LIMEN/v1/usage | jq '{settled_cost_usd, estimated_cost_usd,
   cost_divergences, cost_divergence_usd}'`.
2. Compare the model's price in `models[]` with the provider's current price list.
   A stale table is the most common cause.
3. Budgets are charged the settled amount, so limits are correct even while the
   estimate is wrong. The alert is about reporting, not enforcement.

### LimenBudgetOverruns

1. `lc $LIMEN/v1/budgets | jq` — which agent.
2. The pre-flight check uses the declared `input_tokens` / `expected_output_tokens`;
   the provider then reports the real count. An agent that routinely overruns has
   an estimate that is too optimistic — fix the client's declaration, or raise the
   limit deliberately.

### LimenDeadlineExceeded

1. `lc $LIMEN/v1/usage | jq '.deadline_exceeded'`.
2. The turn was cut at `deadline_ms` and the client saw a deny, but the upstream
   already ran and its usage was settled. Cost rises with nothing to show for it.
3. Either the provider is slower than the deadline allows, or the deadline is
   unrealistic for the model. Change one of them; do not remove the deadline.

## Routine operations

### Rolling restart

1. Take the replica out of rotation by letting it drain: send `SIGTERM`. `/readyz`
   returns `503` immediately, `/healthz` keeps returning `200` for the grace
   window, in-flight requests get up to 20s.
2. Confirm the new replica reports the same `policy_digest` and `graph_digest`
   (`/v1/version`) before it takes traffic. Different digests mean a half-applied
   config rollout.

### Credential rotation

See the README section "Rotating credentials without a rollout". Short version:
stage the new token with the old one in `previous_tokens`, `POST /v1/admin/reload`
(or `kill -HUP`), migrate clients, then remove the old token and reload again.

### Policy or tool-graph change

Not a hot reload, by design. Edit the config, restart one replica, and check
`/v1/version` for the new digest plus `/v1/audit/verify` for a continuous chain.
The startup golden gate runs before the listener opens; if it fails the process
refuses to start and the old replica keeps serving.

### Scaling replicas

`state.replicas` must match reality, and every replica needs `state.shared_path`
and `audit_log_path`. Without the shared path the gateway refuses to start when
`replicas > 1` — a per-replica budget is not a budget.

## Verifying the audit trail

```bash
lc $LIMEN/v1/audit/verify | jq
# {"ok":true,"source":"file","checked":1042,"first_break":null,"signatures_checked":1042}
```

`ok: false` with a `first_break` sequence number means the chain was edited,
reordered or truncated at that point. Preserve the file, do not rewrite it, and
treat every entry after the break as unverified.

## What to collect for an escalation

- `/v1/version` (build + policy/graph digests)
- `/readyz` with an operator token
- `/v1/state`, `/v1/audit/status`
- The alert's time window and the matching log lines (`event` field, `x-request-id`)
- `limen_audit_verify` output, if the incident involves the trail
