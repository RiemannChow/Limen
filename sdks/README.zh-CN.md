# Limen 客户端 SDK

SDK 不是必需：网关本身就是 HTTP + JSON。当多个 Agent 需要一致的降级、鉴权和链路透传行为时，SDK 才有价值。

## 线上契约

| 项目 | 值 |
| --- | --- |
| 决策接口 | `POST /v1/invoke` |
| 请求 | `agent_id`、`session_id`、`tool_calls[]`，可选 `intent`、`prompt_prefix`、`labels`、`tenant` |
| 响应 | `decision`（`allow` / `escalate` / `deny`）、`reason`、`trace_id`、`task_id`、`active_tools[]`、可选 `route` |
| 鉴权 | `Authorization: Bearer <token>` |
| 链路关联 | `x-request-id` 会被日志与变更审计透传 |
| 审计 | `GET /v1/audit/verify`、`GET /v1/audit/changes?limit=` |

`session_id` 必须在一次会话内保持稳定：网关按它维护信念状态，并跨工具调用做可达性检查。

## 已支持语言

| 语言 | 包 | 状态 |
| --- | --- | --- |
| Java 17+ | [`limen-sdk-java`](java/README.zh-CN.md) | 可用 |

其它语言直接按上面的契约实现即可。任何 SDK 都应遵守：

- 未知或不可用的响应必须拒绝，即使配置了 `fail-open` 也不能放行。
- `fail-open` 只适用于网络故障和非 2xx 响应。
- 不要自动重试 `POST /v1/invoke`：它会改变会话状态和预算。
- 不要记录 token；要把调用方的 `x-request-id` 透传下去。
