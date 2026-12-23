# Limen

[English](README.md) | **简体中文**

**Agent 流量的执行边界，而不是更聪明的反向代理。**

大多数 LLM 网关只优化两个数字：调哪个模型、花了多少 token。Agent 流量打破了这套框架：它是有状态的、多步的，有双重攻击面（不可信内容 + 特权工具），而且工具上下文持续膨胀。Limen 正是围绕这些特性构建的。

## 已实现的能力

| Crate | 角色 | 结构思路 |
| --- | --- | --- |
| `limen-audit` | 语义防火墙 | 在"已启用工具图"上做有界前向可达性分析。它拒绝的是**使能步骤**，而不只是最后一个工具调用。隐藏污染用 POMDP 式信念跟踪，并投影到抽象状态。内置确定性灰盒模糊测试。 |
| `limen-cache` | 联合调度器 | 在一张 `模型 × {复用, 迁移, 压缩, 重算, 丢弃}` 决策表上，按费用、预填充时间和 SLO 惩罚打分。KV Cache 是一等调度对象。内置可复现的负载模拟。 |
| `limen-mcp` | 工具面语义收敛 | 客户端只看到 `tool_search` + `execute_tool`。网关维护 BM25 + 哈希稠密投影的混合索引，用倒数排名融合（RRF）返回 top-k 紧凑描述。OpenAPI 文档可直接变成 MCP 工具。 |
| `limen-bus` | A2A 消息总线 | 每任务一个有界通道，显式背压信号向上游传播，持久化 JSONL 日志，按序号与类型回放，带校验的任务状态机。 |
| `limen-trace` | 学习信号 | 结构化 span，可按 agent/工具/状态/文本查询，并挖掘成失败模式与工具成功率统计——同一份数据既驱动审计，也驱动 Agent 自我改进。 |
| `limen-gateway` | 数据面 | HTTP API + CLI，把五个模块串成一条 fail-closed 流水线。 |

## 快速开始

```bash
cargo test --workspace
cargo run -p limen-gateway -- doctor
cargo run -p limen-gateway -- fuzz --iterations 1024
cargo run -p limen-gateway -- simulate --requests 4096
cargo run -p limen-gateway -- serve --listen 127.0.0.1:8080
```

`--listen` 同样读取 `LIMEN_LISTEN`。

然后打开 **http://127.0.0.1:8080/** 使用内置的交互式测试控制台。它是一个由网关自身提供的单文件自包含 HTML 页面，不依赖任何外部资源，调用的就是任意客户端会用的同一套 HTTP 端点：一键放行 / 拒绝 / 升级演示、实时决策管线、trace 驱动的 span 瀑布图、Agent 舰队总览、语义模糊测试、MCP 工具检索、A2A 总线背压与回放、trace 查询、学习信号与缓存模拟。

使用自定义策略 / 模型 / 工具集：

```bash
cargo run -p limen-gateway -- serve --config examples/config.json
```

## 多厂商优先级调度

参考[配置示例](examples/providers.json)，替换示例地址、模型别名、上下文限制和价格，设置已启用厂商对应的环境变量。使用 `cargo run -p limen-gateway -- serve --config examples/providers.json` 启动。配置中 `providers` 和旧版 `upstream` 二选一，修改配置文件后重启。

聊天接口传入 `model: "flash"`，调用接口会在有可用厂商的逻辑模型中自动选择。各厂商的 `models` 将逻辑模型名映射到实际模型名。按数组顺序优先使用套餐内额度，示例默认关闭付费备用线路。每个启用的厂商都有可能收到提示词。网关不查询余额，也不保证免费，费用按逻辑模型配置估算。

本地重试结束后，遇到 HTTP 429、5xx、网络故障或熔断会切换到下一条匹配线路，其他 4xx 会终止请求。各次聊天尝试共用一个截止时间，响应中的 `limen.provider` 标明实际厂商。SSE 只在流建立前切换。网络故障后的重试可能重复计费。

### 调度看板

打开[模型调度](http://localhost:8080/console#schedule)。未配置厂商时可进入浏览器本地演示。接入厂商后，拖动行或点击箭头调整优先级，用开关启停线路。修改会写入审计记录，对当前实例的新请求生效，重启后恢复文件配置。启用付费厂商可能产生费用。向其他用户开放网关前请启用鉴权。

面板每 5 秒刷新。每次访问一家厂商计一次调用，平均耗时包含该厂商的重试，熔断跳过不计入调用。SSE 只统计连接建立结果。最近 100 次调度可展开查看逐次 HTTP 记录。历史和计数保存在内存中。只有配置 `free: true` 的线路计入当日 UTC 节省估算，按聊天响应的输入、输出 token 和逻辑模型配置单价计算，不含流式请求和缺失用量的响应。估算不改变账单和预算。

`GET /v1/providers` 返回运行时状态。POST 提交当前 `revision` 和由 `{name, enabled}` 组成的完整有序 `providers` 数组，过期版本会被拒绝。启用鉴权时，两种操作都要求 operator 权限。

## 一次请求，端到端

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

返回包含审计判定、从 MCP 索引里选出的紧凑工具、带可读解释的联合路由决策，以及接收该消息的 A2A 任务。

试试 payload 检查器抓不到的案例——不可信内容摄入之后再去申请能力：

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

第二个调用即使自身 payload 无害也会被拒绝：从那个状态出发，`send_email` 和 `wire_transfer` 已经变得可达。

## HTTP API

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| `POST` | `/v1/invoke` | 完整 审计 → MCP → 路由 → 总线 流水线 |
| `GET` | `/v1/trace` | 查询 span（`trace_id`、`agent_id`、`tool`、`status`、`q`、`limit`） |
| `GET` | `/v1/trace/signals` | 失败模式与工具统计 |
| `POST` | `/v1/audit/fuzz` | 运行灰盒模糊测试（`iterations`、`seed`） |
| `GET` | `/v1/audit/policy` | 当前策略 |
| `GET` | `/v1/audit/trail?limit=` | 审计轨迹中的最近条目（决策与变更），以及落盘状态 |
| `GET` | `/v1/audit/changes?limit=` | 仅状态变更，含操作者、动作、目标与摘要 |
| `GET` | `/v1/audit/verify` | 验证 SHA-256 哈希链；需读取响应体中的 `ok` |
| `GET` | `/v1/audit/status` | 链尖、轮转次数、sink 与锚点错误——只有计数，不含条目 |
| `GET`、`POST` | `/v1/providers` | 查看厂商状态与请求记录，调整优先级及开关 |
| `POST` | `/v1/cache/simulate` | 联合调度 vs 纯比价模拟 |
| `GET` | `/v1/cache/compat` | KV 兼容性注册表统计 |
| `POST` | `/v1/cache/pin` | 把某个提示前缀固定到某个模型 |
| `POST` | `/v1/cache/invalidate` | 使某个已固定前缀失效 |
| `GET` | `/mcp/tools/list?intent=...` | 紧凑工具描述 |
| `POST` | `/mcp/tools/call` | `tool_search`、`trace_query`、`audit_explain` 或已注册工具 |
| `POST` | `/v1/bus/tasks` | 创建一个持久任务通道 |
| `POST` | `/v1/bus/tasks/{id}/messages` | 发送；返回序号与可选背压 |
| `GET` | `/v1/bus/tasks/{id}/messages?consumer=&wait_ms=` | 消费一条消息 |
| `GET` | `/v1/bus/tasks/{id}/replay?from_seq=&kinds=` | 回放不可变日志 |
| `GET` | `/v1/agents` | 按 Agent 的舰队总览：请求数、允许/拒绝/升级、拒绝率、token、成本、最近活跃 |
| `GET` | `/v1/usage` | 声明/真实 token 合计、结算成本、成本偏离、deadline 超时与按模型拆分 |
| `GET` | `/metrics` | Prometheus 风格计数器，含 token 与按模型序列 |
| `GET` | `/v1/version` | 构建标识：crate 版本、commit、构建时间、策略与工具图摘要（公开） |
| `GET` | `/v1/config/effective` | 文件加环境变量覆盖后的实际配置，所有密钥脱敏（仅 operator） |
| `POST` | `/v1/admin/reload` | 不重启从配置文件轮换凭据；策略变更会被拒绝（仅 operator） |
| `GET` | `/readyz` | 承载流量时 `200`，进入排空后 `503` |
| — | `limen healthcheck` | 基于 `/readyz` 的 CLI 探针，退出码 `0`/`1`，不需要 `curl` |

## 客户端 SDK

SDK 不是必需——所有能力都能通过 HTTP 使用。多个 Agent 需要一致的鉴权、降级与链路透传时，从 [`sdks/`](sdks/README.zh-CN.md) 开始：

| 语言 | 包 | 说明 |
| --- | --- | --- |
| Java 17+ | [`limen-sdk-java`](sdks/java/README.zh-CN.md) | 同步/异步决策、Bearer 鉴权、fail-open/closed、审计辅助 |

SDK 契约刻意让未知或损坏的 decision 一律拒绝（即使 `fail-open`），并且绝不自动重试 `POST /v1/invoke`，因为它会改变会话状态。

## 安全边界

`limen serve` 默认是本地 demo，配置之后就是一道锁住的门。三道关卡在所有 handler 之前执行，覆盖除公开路径（`/`、`/console`、`/healthz`、`/readyz`、`/metrics`、`/v1/version`）之外的全部路由：

| 关卡 | 行为 | 配置项 |
| --- | --- | --- |
| 入站鉴权 | `Authorization: Bearer <token>` 或 `x-limen-token: <token>`。缺失或错误 → `401` 并带 `WWW-Authenticate`，同时累加 `limen_auth_failures_total` | `security.require_auth`、`security.tokens` |
| 全局限流 | 进程级令牌桶。超额请求 → `429` 并带 `Retry-After`，计入 `limen_rate_limited_total` | `security.rate_limit_rps`、`security.rate_limit_burst` |
| 请求限额 | 请求体上限 → handler 执行前直接 `413`。在飞请求上限走排队而非丢弃 | `security.max_body_bytes`、`security.max_concurrency` |

两种错误配置会在启动时被拒绝，而不是被默默容忍：

- 打开了 `require_auth` 却没有配置任何 token —— 网关拒绝启动，而不是要么锁死所有人、要么放所有人进来。
- 打开了 `require_identity` 但 `identity.secret` 仍是源码里自带的 `limen-development-secret` —— 这个字符串是公开的，接受它等于允许任何人自签 Agent 卡。

凭据和密钥不必写进 JSON 文件。每一项设置都有环境变量覆盖，可以直接来自编排器的密钥存储：

| 环境变量 | 字段 |
| --- | --- |
| `LIMEN_REQUIRE_AUTH` | `security.require_auth` |
| `LIMEN_AUTH_TOKENS` | `security.tokens`（逗号分隔） |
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

一个生产形态的启动方式：控制台对运维仍然开放，但每个 API 调用都需鉴权：

```bash
export LIMEN_REQUIRE_AUTH=true
export LIMEN_AUTH_TOKENS="$(cat /run/secrets/limen_token)"
export LIMEN_IDENTITY_SECRET="$(cat /run/secrets/limen_identity)"
export LIMEN_REQUIRE_IDENTITY=true
export LIMEN_RATE_LIMIT_RPS=200
export LIMEN_RATE_LIMIT_BURST=400
cargo run -p limen-gateway -- serve --config examples/config.json
```

`limen doctor` 会打印解析后的安全姿态，配置错了在开始承载流量之前就能看见：

```
security: auth on (1 token(s)); body<=2097152 bytes; concurrency<=512; rate 200 rps, burst 400
```

开启鉴权后控制台仍然可用：页头有一个凭据按钮，把 token 存进 `sessionStorage`，并在每次控制台请求上作为 `Authorization: Bearer` 发送。没有 token 时按钮显示 `未鉴权`，被拒绝的调用会指向它，而不是静默失败。

### 不发布就能轮换凭据

token 只存在于一个地方——配置文件。所以轮换就是：改文件，然后 `kill -HUP <pid>` 或 `POST /v1/admin/reload`。整组凭据一次性原子替换，请求要么看到旧集合、要么看到新集合，不会出现只生效一半的中间状态。

```bash
# 第一步：新 token 生效，旧 token 暂时保留为可用
jq '.security.principals[0].token = "new" | .security.principals[0].previous_tokens = ["old"]' \
  /etc/limen/config.json > /tmp/c && mv /tmp/c /etc/limen/config.json
kill -HUP "$(pidof limen)"

# 第二步：所有客户端都切过来之后，移除退休的 token
jq '.security.principals[0].previous_tokens = []' /etc/limen/config.json > /tmp/c \
  && mv /tmp/c /etc/limen/config.json
kill -HUP "$(pidof limen)"
```

`POST /v1/admin/reload` 只允许 operator 调用，返回的是指纹而不是 token：

```json
{"reloaded":true,"credentials":{"tokens":0,"principals":2,
  "added":["9f2c1e0a7b3d4c58"],"removed":["41ab07d2c9e15f60"]},
 "policy_digest":"...","graph_digest":"..."}
```

重载刻意做得很窄：只换凭据，限额、公开路径、限流器、策略和工具图都不动，所以一次轮换不可能顺手把权限放大。策略或工具图的改动会被拒绝并提示 `restart required`——它们必须先过启动时的 golden gate 才能裁决流量，这也是"策略变更不做热加载"的根本原因。每次重载都会向审计轨迹写一条 `security.reload` 变更记录。

## 传输与生命周期

两件在出事之前看不见的运行时问题：流量以明文穿过网络，以及进程重启时必然丢掉在飞请求。

**TLS 终止**在进程内完成。把 `tls.cert_path` / `tls.key_path` 指向 PEM 证书链与私钥，监听器就变成 HTTPS；不配则保持明文，并且当监听地址不是环回地址时启动会打警告。TLS 1.3 与 HTTP/2 通过 rustls 的 `ring` provider 协商——和身份 HMAC 用的是同一套密码学实现，只保留一条密码学栈而不是两条。

**优雅关闭**在 `SIGTERM` 或 `Ctrl-C` 时分两阶段执行：

1. `/readyz` 翻成 `503 {"status":"draining"}`，而 `/healthz` 继续返回 `200`。监听器在 `runtime.drain_grace_ms`（默认 2 秒）内继续接受连接，这段窗口就是留给负载均衡器察觉的时间。
2. 监听器关闭，在飞请求最多再获得 20 秒完成。

这个顺序才是重点：`/healthz` 说的是"进程还活着"，`/readyz` 说的是"把流量发给我"。把两者混为一谈，正是滚动重启变成一片客户端错误的根本原因。

**就绪检查看依赖，不只看排空标记。** 一个写不了审计、读不到共享快照的副本是"活着但没用"：它会照常收流量、照常裁决，然后把裁决理由弄丢。所以 `/readyz` 报告三种状态——`ready`、`draining`、`degraded`——最后一种返回 `503`：

```bash
curl -s http://127.0.0.1:8080/readyz | jq
# {"status":"ready","checks":{"state":"ok","audit":"ok","upstream":"configured"},"failed":[]}
```

`state` 只在配置了 `state.shared_path` 时是关键项，`audit` 只在配置了 `audit_log_path` 时是关键项。探针会获取状态写锁并重新读取快照，因此被截断的文件、残留的锁文件、被卸载的卷，都会在下一个请求"对着空快照把预算清零"之前被发现。失败细节不对匿名调用方返回（错误信息里带路径），携带 operator 凭据时才展示。

```bash
export LIMEN_LISTEN=0.0.0.0:8443
export LIMEN_TLS_CERT=/etc/limen/cert.pem
export LIMEN_TLS_KEY=/etc/limen/key.pem
export LIMEN_DRAIN_GRACE_MS=5000
cargo run -p limen-gateway -- serve
```

## 部署

两阶段 `Dockerfile`：构建完把网关放到 `debian:bookworm-slim` 上，以非特权用户运行，不带编译器，也没有 shell 依赖。运行阶段只需要 CA 根证书，因为二进制链接的是 rustls 而不是 OpenSSL。

```bash
docker build -t limen .
docker run --rm -p 8080:8080 \
  -e LIMEN_AUTH_TOKENS="$(cat /run/secrets/limen_token)" \
  -e LIMEN_IDENTITY_SECRET="$(cat /run/secrets/limen_identity)" \
  -e LIMEN_REQUIRE_IDENTITY=true \
  limen
```

镜像默认按服务器而不是 demo 的行为启动：`LIMEN_LISTEN=0.0.0.0:8080`、JSON 日志、`LIMEN_REQUIRE_AUTH=true`。没有给 `LIMEN_AUTH_TOKENS` 的容器会拒绝启动——安全边界那条 fail-closed 规则在镜像里同样成立。

`limen healthcheck` 就是探针。它用的是二进制已经链接的 HTTP 客户端，所以镜像里不需要 `curl`：

```bash
limen healthcheck --url http://127.0.0.1:8080/readyz --timeout-ms 2000
```

2xx 退出 `0`，否则 `1`；不给 `--url` 时读 `LIMEN_HEALTHCHECK_URL`。Kubernetes 里存活探针指 `/healthz`、就绪探针指 `/readyz`：排空期间前者继续 `200`，后者返回 `503`。

`.github/workflows/ci.yml` 跑 `cargo fmt --check`、`cargo clippy -D warnings`、`cargo test`，再重跑一遍上面的参考数字（防止 README 与行为漂移），以及一次不发布任何东西的 Docker 构建。

### 溯源：跑的是哪个 build、哪份配置

发布后第一个问题永远是"这是哪个版本，加载了什么配置"。两个答案都只要一次请求：

```bash
curl -s http://127.0.0.1:8080/v1/version | jq
# {"service":"limen","version":"0.1.0","git_sha":"a1b2c3d","build_time":"2026-12-09T10:00:00Z",
#  "profile":"release","target":"aarch64-macos","started_at_unix_ms":1765300000000,
#  "uptime_ms":93210,"policy_version":"prod-v1","policy_digest":"9f2c1e...",
#  "graph_digest":"41ab07...","replicas":2,"config_path":"/etc/limen/config.json"}
```

`git_sha` 与 `build_time` 是 CI 注入的编译期常量（`LIMEN_GIT_SHA`、`LIMEN_BUILD_TIME` 构建参数）；本地 `cargo build` 会如实报告 `unknown`，不会编造 commit。`policy_digest` 和 `graph_digest` 是判断两个 pod 是否在用同一套规则裁决流量的唯一可靠依据——`policy_version` 是人手写的标签，摘要才是内容本身。

`/v1/config/effective` 返回文件加上全部 `LIMEN_*` 覆盖后真正生效的配置，每个密钥替换为存在性标记：

```json
{"security":{"require_auth":true,"tokens":{"count":2},
  "principals":[{"principal":"agent:planner","role":"agent","scopes":["tool:weather"],"tokens":2}]},
 "audit":{"signing_key":{"set":true},"sink_token":{"set":true}},
 "identity":{"secret":{"set":true}}}
```

它只允许 operator 调用：安全姿态的形状（有几个凭据、哪些路径公开、审计签名是否开启）本身就是敏感信息，即使不返回任何 token。用它确认"我的环境变量到底有没有生效"，不必去翻进程环境。

### 共享状态是一个有生命周期的文件

多副本部署把 `state.shared_path` 指向共享卷上的 JSON 快照。每次变更先抢锁文件、重读快照、应用改动、原子 rename 写回，所以两个副本不会交错写入。整套机制就这些——不需要 Redis，也不需要多一个"出事要打电话叫醒人"的服务。

里面有两样东西没人管就会无限增长，而其中一个失败模式比增长更糟：

- **幂等键**带插入时间，超过 `state.idempotency_ttl_ms`（默认 1 小时，`0` 表示永不过期）即失效。查找走 map 而不是线性扫列表，所以重放保护不会随运行时长变慢。硬上限 `state.max_idempotency_keys`（默认 10 万）会优先淘汰最旧的。旧版本写出的快照是纯字符串数组，读取时会被识别、标记为"远古"，在下一次清理时过期，而不是永久保留。
- **解析不了快照时绝不覆盖它。** 以前读失败会回退成空默认值，下一次写入就把空状态落盘——一个被截断的文件会静默清空所有预算。现在的行为是：请求用进程内最后一份好数据裁决，文件原样留给运维排查，副本报告 degraded。

```bash
export LIMEN_STATE_IDEMPOTENCY_TTL_MS=3600000
export LIMEN_STATE_MAX_IDEMPOTENCY_KEYS=100000
curl -s http://127.0.0.1:8080/v1/state | jq
# {"backend":"shared-file","path":"/shared/state.json","degraded":false,"entries":412,
#  "idempotency_keys":380,"bytes":48213,"write_errors":0,"read_errors":0,"pruned":31,...}
```

同样的数字也导出为指标，让这个文件不再是"看不见的文件"：

| 指标 | 含义 |
| --- | --- |
| `limen_state_write_errors_total` | 写失败次数；每一次都意味着有一笔扣减没落盘 |
| `limen_state_read_errors_total` | 读失败次数；degraded 就绪状态的触发点 |
| `limen_state_pruned_total` | 因 TTL 或上限被淘汰的键数 |
| `limen_state_entries` / `limen_state_idempotency_keys` | 快照条目数 |
| `limen_state_bytes` | 磁盘上的快照大小 |
| `limen_state_degraded` | 最近一次访问失败时为 `1` |

### 怎么运维它

三个文件，省得有人从零开始猜告警阈值：

- [`deploy/prometheus/limen-alerts.yaml`](deploy/prometheus/limen-alerts.yaml) —— 覆盖可用性、持久性、流量的 14 条规则。每条表达式用的都是网关真正导出的指标，每条规则都带 `runbook_url` 指向下面的对应章节。
- [`deploy/grafana/limen-dashboard.json`](deploy/grafana/limen-dashboard.json) —— 决策分布、延迟分位数、审计持久性、快照体积、结算成本与估算成本对比，带实例筛选。
- [`docs/runbook.md`](docs/runbook.md) / [`docs/runbook.zh-CN.md`](docs/runbook.zh-CN.md) —— 前五分钟查什么、每条告警怎么处置、以及日常操作（滚动重启、轮换、策略变更、扩副本）。

```bash
# 把规则挂进 Prometheus
rule_files:
  - /etc/prometheus/limen-alerts.yaml

# 导入看板
curl -sS -X POST "$GRAFANA/api/dashboards/db" \
  -H "authorization: Bearer $GRAFANA_TOKEN" \
  -H "content-type: application/json" \
  -d "{\"dashboard\": $(cat deploy/grafana/limen-dashboard.json), \"overwrite\": true}"
```

## 延迟分位数

以前 `/metrics` 只有 counter，P99 根本算不出来。`limen_http_request_duration_ms` 现在是 Prometheus 直方图，13 个固定桶（1、2、5、10、25、50、100、250、500、1000、2500、5000、10000 ms）加隐式的 `+Inf`，每个序列还带 `_sum` / `_count`：

```
limen_http_request_duration_ms_bucket{route="/v1/invoke",status="2xx",le="5"} 198
limen_http_request_duration_ms_bucket{route="/v1/invoke",status="4xx",le="+Inf"} 20
limen_http_request_duration_ms_sum{route="/v1/invoke",status="2xx"} 412.731
limen_http_request_duration_ms_count{route="/v1/invoke",status="2xx"} 200
```

桶是累积的，按 `route` 和状态类别（`2xx`、`4xx`、`5xx`）打标签，慢失败因此单独可见，不会被平均值抹掉。分位数就是累积计数第一次达到 `q × count` 的那个 `le`。

`route` 刻意做了有界化：直接用原始路径会给每个 task id 生成一个序列，采集端会被打死。静态段保留，像 ID 的段折叠成 `{id}`，超过六段的路径把尾部折叠。实测中五次 `/v1/bus/tasks/tail-test/messages` 调用只产生**一个** `/v1/bus/tasks/{id}/messages` 序列，1.2 秒的尾延迟落在 2500ms 桶。

记录发生在最外层访问日志中间件里，所以鉴权和限流的拒绝也被计入——只统计成功请求的 P99 会把慢失败路径藏起来。

## 真实用量、deadline 与成本告警

用量在每个 turn 结算时只记录一次。上游返回 `usage` 块时，服务商上报的计数就是可计费的事实：它会替换调用方声明的计数，并按选中模型的 `ModelSpec` 计价，而不是按路由估算计价。没有配置上游、或服务商没有返回 `usage` 时，记录声明值并显式标注 `source: "declared"` / `"declared_fallback"`，估算值不会伪装成实测值。

结算结果出现在三个地方：`GET /v1/usage`（`real_*` token、`settled_cost_usd`、按模型的 `settled_cost_usd` / `settled_calls`）、审计决策条目的 `usage` 字段，以及 `usage.settle` trace span。预算按结算后的 token 与成本扣减，不再按估算扣减。

`deadline_ms` 是硬性请求预算，不是路由提示。网关会在路由前、上游调用前和返回前检查它，并把剩余预算传给 HTTP 传输层，慢服务商无法超出这个时间。超时的 turn 返回 `deny`，并带上已耗时与预算；如果服务商已经完成调用，其用量与成本仍会结算并出现在 `audit.usage` 里。

| 环境变量 | 作用 | 默认 |
| --- | --- | --- |
| `LIMEN_COST_ALERT_PCT` | 实际成本相对估算偏离超过该百分比时告警 | `25` |
| `LIMEN_COST_ALERT_MIN_USD` | 绝对金额低于该值时忽略偏离 | `0.000001` |

同时超过两个阈值时，会增加 `limen_cost_divergences_total`、把绝对差额累加到 `limen_cost_divergence_usd`、打出 `cost.divergence` 警告日志，并向审计轨迹写入一条 `cost.divergence` 变更记录。`limen_deadline_exceeded_total` 统计 deadline 超时，`limen_budget_overruns_total` 统计结算成本超过预检预算的 turn。

## 日志

每一行都是一个事件，带稳定的 `event` 名和机器可读字段，采集端不需要正则就能索引 `event`、`status`、`duration_ms`。

| 环境变量 | 取值 | 默认 |
| --- | --- | --- |
| `LIMEN_LOG_LEVEL` | `off`、`error`、`warn`、`info`、`debug` | `info` |
| `LIMEN_LOG_FORMAT` | `json`、`text`、`auto` | `auto`（终端用 text，管道用 JSON） |

```json
{"auth":true,"event":"gateway.start","level":"info","listen":"127.0.0.1:8094","max_body_bytes":2097152,"rate_limit_rps":0,"tls":false,"ts":"2026-12-08T08:15:51.833Z","version":"0.1.0"}
{"duration_ms":3,"event":"http.request","level":"info","method":"POST","path":"/v1/invoke","request_id":"upstream-abc-123","status":200,"ts":"2026-12-08T08:15:53.681Z"}
```

`http.request` 带 `request_id`、`method`、`path`、`status`、`duration_ms`。请求 ID 优先取入站 `x-request-id`（这样前置代理或调用方可以把两侧日志串起来），没有就自己生成；两种情况都会回写到响应头，一次坏请求因此可以从头查到尾。过长或非 ASCII 的 ID 会被替换，不会原样反射。

存活、就绪、metrics 与控制台外壳按 `debug` 记录：每几秒一次的探针在默认级别下是噪音而不是信号。真要看得把级别调到 `debug`。

事件名：`gateway.start`、`gateway.insecure_listen`、`gateway.shutdown.begin`、`gateway.shutdown.complete`、`gateway.serve_failed`、`http.request`。

## Agent 舰队可观测性

`GET /v1/agents` 把已记录的 span 折叠成每个 Agent 一行：请求数、允许 / 拒绝 / 升级 / 准入拒绝数、拒绝率、输入输出 token、估算成本、平均 span 耗时、最近活跃时间、所属租户、常用工具与常用模型。结果按成本降序，并附全局合计。控制台的 **Agent 舰队** 面板把同一份数据渲染成表格，带允许/拒绝/升级的迷你条和分色拒绝率；点击任意一行即可下钻到该 Agent 的真实逐次调用 span 瀑布图。

## 开发者兼容

`POST /v1/chat/completions` 接受常见的 OpenAI 风格字段（`model`、`messages`、`max_tokens`、`stream`），返回 `id`、`object`、`choices` 和 `usage`，并额外带一个 `limen` 块，包含 trace id 与决策。该请求在任何上游调用之前仍会走完整的 Limen 流水线。

边界说明：为兼容性接受 `stream: true`，但该端点返回单个 JSON 响应。要做增量的工具调用审计，请用 `/v1/stream/events`（调用方提供事件），或用 `POST /v1/upstream/stream` 代理真实的 OpenAI 兼容 SSE 流。SSE 端点会在转发每一帧之前审计已完成的工具调用：被拒绝或暂停的帧会被扣下，每个被审计的决策都会发出一个 `limen.verdict` 事件。除非上游适配器上报真实用量，提示 token 数是 `len/4` 的近似值。MCP 工具发现与 A2A 任务/总线端点有各自的形态，不被这个兼容端点包装。

## 租户隔离

请求从已验证身份，或从显式的 `tenant` 字段 / `tenant` 标签解析出租户。不一致会在审计、预算、准入或路由之前被拒绝。预算、准入键、KV 前缀 pin 与 trace span 都按租户隔离；`GET /v1/trace?tenant=...` 只返回该租户的 span，缓存 pin/invalidate 端点携带的租户无法修改另一个租户的 pin。`GET /v1/tenants` 报告已知租户与按租户的请求计数，同时导出为 `limen_tenant_requests_total`。

## 审计轨迹

`GET /v1/trace` 回答"这次请求发生了什么"。审计轨迹回答另外两个问题：这个 Agent 想做什么、我们判了什么（`kind: decision`），以及谁改了网关状态（`kind: change`）。两类条目共用一个 append-only、防篡改的链条，并且能活过进程。

| 环境变量 | 作用 | 默认 |
| --- | --- | --- |
| `LIMEN_AUDIT_LOG_PATH` | append-only JSONL 文件；不配则只保留在内存 | 未设置 |
| `LIMEN_AUDIT_LOG_CAPACITY` | `/v1/audit/trail` 背后的内存环深度 | `5000` |
| `LIMEN_AUDIT_MAX_BYTES` | 活动文件达到该大小即轮转；`0` 表示不按大小轮转 | `67108864` |
| `LIMEN_AUDIT_MAX_FILES` | 保留的代数（当前文件 + 轮转文件） | `10` |
| `LIMEN_AUDIT_RETENTION_DAYS` | 删除超过该天数的轮转文件；`0` 表示不按时间清理 | `0` |
| `LIMEN_AUDIT_SINK_URL` | 将每条记录镜像到 append-only HTTP 接收端 | 未设置 |
| `LIMEN_AUDIT_SINK_TOKEN` | 远程接收端的 Bearer token | 未设置 |
| `LIMEN_AUDIT_SINK_TIMEOUT_MS` | 接收端/锚定请求超时 | `2000` |
| `LIMEN_AUDIT_SIGNING_KEY` | 对每条链 hash 做 HMAC 签名的密钥，验链时会校验签名 | 未设置 |
| `LIMEN_AUDIT_ANCHOR_URL` | 接收已签名链尖的外部服务 | 未设置 |
| `LIMEN_AUDIT_ANCHOR_EVERY` | 每 N 条记录锚定一次 | `100` |
| `LIMEN_AUDIT_LOG_READS` | 把每次读取审计 API 记为 `audit.read` 变更条目 | `true` |

轮转不会打断 hash 链；进程重启后会从保留文件中最后一条记录继续。远程接收端或锚定失败会计入 `limen_audit_sink_errors_total` / `limen_audit_anchor_errors_total`，并且不会让原始请求失败——本地文件仍是事实来源。`GET /v1/audit/trail`（以及 `/v1/audit/changes`）返回的 `status` 块会报告 `signed`、`rotations`、`sink_writes`、`sink_errors`、`anchors` 和 `anchor_errors`。

每个条目一行，每次写入即刷盘，所以崩溃最多丢掉正在写的那一行。每条都带 `seq`、`prev` 和 `hash`；`hash` 是对该条目的规范化 JSON 与上一条 hash 做 SHA-256 的结果：

```json
{"kind":"decision","agent_id":"planner","decision":"deny","reason":"tool `delete_records` is unconditionally denied by policy","session_id":"a2","task_id":"","tenant":"default","tools":["delete_records"],"trace_id":"tr-d9432a9f18b82f1c-1796718252773","seq":42,"prev":"3f1c...","hash":"9a2b..."}
```

```json
{"kind":"change","actor":{"kind":"credential","fingerprint":"b7e1a3d9c4f20a86","authenticated":true},"action":"golden.baseline.install","target":"demo-v1","digest":"0fd8a41c55e29013","detail":{"cases":12,"pass_rate":1.0,"request_id":"..."},"seq":43,"prev":"9a2b...","hash":"c4d5..."}
```

编辑、删除或重排任何一行，都会在该处打断链条。重启时链条从文件尾部续接，而不是把 `seq` 重置为 1。

`GET /v1/audit/trail?limit=N` 返回最近的条目（由旧到新）以及落盘状态（`durable`、`path`、`written`、`write_errors`、`sequence`、`hash`、`hash_algorithm`）。`GET /v1/audit/changes?limit=N` 只筛出状态变更。两者即使没配文件也能用，因为内存环始终有数据。

`actor` 里永远不会写凭据。开启鉴权时记录被接受凭据的 SHA-256 截断指纹；未开启鉴权时标记为 `anonymous`。当前覆盖的变更动作有 `policy.feedback.apply`、`golden.baseline.install`、`cache.pin`、`cache.invalidate` 和 `identity.agent_card.sign`。

`GET /v1/audit/verify` 在配置了文件时检查整个文件，否则检查内存环。返回 `{ok, source, checked, first_break, reason}`。`200` 只表示端点执行成功——链条是否完整，客户端必须读 `ok`。

决策条目由管道外层的包装函数统一写入，而不是在每个返回点各写一次。`invoke` 有六条出口，漏掉一条审计正是审计员会挑出来的那种窟窿；这个钩子不能依赖"记得加"。

写入失败不会让请求失败——判定已经做出并记进了 trace，把磁盘写满升级成网关故障是错的取舍。改为累加 `limen_audit_write_errors_total` 并记 `audit.write_failed` 事件，可告警而不是静默。

## 评测门禁

`POST /v1/audit/eval` 用候选策略回放已记录的审计 span。`GET /v1/audit/golden/demo` 返回一份带版本、含独立期望决策的 golden 数据集；`POST /v1/audit/golden` 安装数据集并保存基线快照，`POST /v1/audit/golden/eval` 用期望决策和基线双重衡量候选策略。当此前通过的用例发生回归，或通过率低于 `min_pass_rate` 时，晋升会被阻止。`GET /v1/audit/golden` 返回当前已安装的数据集与基线。

## 审计如何工作

策略声明的是**禁止状态**（事实的集合），而不是禁止字符串。工具声明前置条件（`requires`、`forbids`）与效果（`produces`、`consumes`）。对每个拟议调用，引擎会：

1. 更新对隐藏状态（例如"这个抓取的页面是否携带注入？"）的贝叶斯信念，
2. 把高后验的隐藏状态投影为具体的污染事实，
3. 应用工具的效果，
4. 用每一条不变量检查结果状态，
5. 在 `max_states` 的约束下，探索最多 `lookahead` 步的所有已启用工具路径。

只要有任何可达状态违反不变量，该调用就会连同具体路径一起被拒绝。Fail-closed：不调模型、不委派、不产生效果。

`limen fuzz` 会变异一个种子语料，并把每个序列回放两遍。naive 基线知道隐藏真值，但只看工具名；真正的引擎只能看到带噪观测。报告给出 `naive_violations`、`audit_violations` 和 `detection_rate`。在捆绑的 demo 策略下（`sensitivity = 1.0`），测试断言相对 naive 基线达到 100% 检出率。这是一个**参考测量**，不是对生产检测器的宣称——请换成你自己的观测模型与阈值。

## 捆绑 demo 的参考数字

两条命令都是确定性的，可自行运行复现：

- `limen fuzz --iterations 1024`：naive oracle 找到 129 个隐藏的未授权状态转移，审计引擎放过了 **0** 个，检出率 **1.0**，覆盖 49 个工具对。
- `limen simulate --requests 4096`：相对纯比价路由，输入成本增益 **8.69x**，TTFT 加速 **1.48x**，综合得分增益 **36.8x**。

这些使用合成 Zipf 负载，并刻意混合了冷热缓存状态。它们说明的是机制，不是生产基准。

## 设计说明 / 边界

- demo 策略与工具图刻意做得小而可读，是起点，不是生产规则集。
- MCP 检索的稠密侧是确定性特征哈希，不是学习出来的 embedding。它零依赖、可替换；RRF 层与具体模型无关。
- KV 模拟使用合成 Zipf 局部性与近似成本/延迟模型。真实部署需要来自你服务栈的实测预填充速率、迁移成本和缓存兼容性。
- 总线日志与审计轨迹都是本地磁盘上的 append-only JSONL；审计条目额外组成 SHA-256 哈希链，可通过 `/v1/audit/verify` 验证。预算、限流桶与幂等键可以借助加锁的 JSON 快照（`state.shared_path`）在多副本间共享——它是一个文件，不是数据库：所有变更串行化，且每次都要重写整个文档。除此之外，exactly-once 投递以及 trace/cache 的跨副本一致性仍不在这个版本范围内。
- trace 存储是有界内存环，满时淘汰最旧的 span。淘汰是 O(1)（`VecDeque::pop_front`）；原来用 `Vec::remove(0)`，一满就在写锁内整体搬移——容量 2000 时每个 span 25.6 µs，现在是 1.7 µs。
- Limen 默认不代理上游模型：`/v1/invoke` 返回的是上游适配器可以执行的**决策与委派**。这让控制面无需凭据即可测试。配置 `upstream` 块，或使用 `/v1/chat/completions` 与 `/v1/upstream/stream` 转发到真实服务商。
- 用量的真实性取决于服务商。上游返回 `usage` 块时 Limen 以它结算，否则回退到调用方声明的计数；它不运行本地分词器。成本按 `ModelSpec` 单价计算，所以单价表与服务商不一致时会表现为成本偏离告警，而不是被静默吞掉。

## 许可证

Apache-2.0。见 [LICENSE](LICENSE)。
