# Limen client SDKs

An SDK is optional: the gateway speaks plain HTTP and JSON. Use an SDK when several agents need the same degradation, auth, and trace-propagation behaviour.

## Wire contract

| Item | Value |
| --- | --- |
| Decision | `POST /v1/invoke` |
| Request | `agent_id`, `session_id`, `tool_calls[]`, optional `intent`, `prompt_prefix`, `labels`, `tenant` |
| Response | `decision` (`allow` / `escalate` / `deny`), `reason`, `trace_id`, `task_id`, `active_tools[]`, optional `route` |
| Auth | `Authorization: Bearer <token>` |
| Correlation | `x-request-id` is echoed into logs and change records |
| Audit | `GET /v1/audit/verify`, `GET /v1/audit/changes?limit=` |

`session_id` must be stable for a conversation: the gateway keeps per-session belief state and evaluates reachability across tool calls.

## Available languages

| Language | Package | Status |
| --- | --- | --- |
| Java 17+ | [`limen-sdk-java`](java/README.md) | Available |

Other languages can follow the contract above directly. Keep these rules in any SDK:

- Unknown or unusable responses must deny, never allow — even under `fail-open`.
- `fail-open` applies only to transport failures and non-2xx responses.
- Never retry `POST /v1/invoke` automatically: it mutates session state and budgets.
- Never log the token. Propagate `x-request-id` from the caller.
