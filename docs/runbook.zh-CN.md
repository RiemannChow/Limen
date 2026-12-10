# Limen 运维手册

告警响了先看什么，动手改之前先确认什么。

下面的命令都假设网关地址在 `$LIMEN`（例如 `http://127.0.0.1:8080`），并且你手里有一个
operator 凭据放在 `$TOKEN`。

```bash
export LIMEN=http://127.0.0.1:8080
export TOKEN="$(cat /run/secrets/limen_operator_token)"
alias lc='curl -sS -H "authorization: Bearer $TOKEN"'
```

## 前五分钟

先跑这四条，再考虑动策略。它们把"进程坏了"和"进程没问题、是环境坏了"分开。

```bash
lc $LIMEN/readyz | jq            # 状态 + 各依赖检查
lc $LIMEN/v1/version | jq        # 哪个 build、哪个策略/工具图摘要
lc $LIMEN/v1/state | jq          # 共享快照健康状况
lc $LIMEN/v1/audit/status | jq   # 链尖、sink/anchor/轮转计数
```

`/readyz` 在携带 operator 凭据时会直接给出失败原因；匿名探测只会说哪个依赖失败了。

## 告警处置

### LimenDown

1. 进程还在吗？`docker ps` / `kubectl get pod`，看重启次数。
2. 读最后 50 行日志。启动失败几乎都是配置校验：`LIMEN_REQUIRE_AUTH=true` 却没配凭据、
   TLS 路径不存在、`state.replicas > 1` 但没有 `state.shared_path`、或者 golden gate
   拒绝了这份策略。
3. 如果反复重启：审计链会从文件末尾续接，恢复后用 `lc $LIMEN/v1/audit/verify` 确认。
   链断了说明有人改过文件，不是重启造成的。

### LimenNotReady

快照读不了或写不了，`/readyz` 返回 `503`。

1. `lc $LIMEN/v1/state | jq` —— 看 `degraded`、`read_errors`、`write_errors`。
2. 查卷：`state.shared_path` 所在文件系统挂载了吗、还有空间吗？有没有残留的 `*.lock`
   且年龄小于 `state.lock_timeout_ms`？超过这个时间锁会被自动回收。
3. **不要**为了"重置"去删快照。解析不了的文件是刻意保留的；如果确实损坏，把它挪走
   （`mv state.json state.json.broken-$(date +%s)`）再重启。预算会从零开始——这是花钱
   那个 owner 的决定，不是值班的人顺手做的决定。

### LimenAuditWriteFailures

网关还在裁决流量，但记不下来。它按设计会继续服务——这正是这条告警是 critical 的原因。

1. `lc $LIMEN/v1/audit/status | jq` —— 看 `write_errors`、`durable`、`path`。
2. 查审计目录的磁盘空间和权限。轮转需要新建文件，所以"目录可写但磁盘满了"也会在这里失败。
3. 如果卷掉了，最快的安全动作是把挂载恢复。不要把 `audit_log_path` 指到一个新文件就算完：
   链会从头开始，而这段缺口正是审计方会追问的东西。
4. 在事件记录里写下时间窗口。这个窗口内的所有裁决都没有持久记录。

### LimenAuditSinkFailures

本地写成功，远端副本落后了。

1. `curl -v -X POST "$SINK_URL" -H "authorization: Bearer $SINK_TOKEN" -d '{}'` ——
   区分认证失败（401）和端点故障（5xx/超时）。
2. 看 `LIMEN_AUDIT_SINK_TIMEOUT_MS`。sink 慢表现为 sink 错误，不会表现为请求延迟，
   因为复制不在请求路径上。
3. 本地轨迹仍然是权威的；缺口只覆盖 sink 挂掉期间写入的条目。是否需要手工导出这段，
   由合规同学决定。

### LimenAuditAnchorFailures

链尖没有送到外部锚点。

1. 先验链本身：`lc $LIMEN/v1/audit/verify | jq`。`ok: true` 说明轨迹完整，只是锚点落后。
2. `LIMEN_AUDIT_ANCHOR_EVERY` 决定多久发布一次链尖；低流量部署可能只是还没到下一个边界。
3. 锚点恢复后，重新发布当前链尖即可。

### LimenStateWriteFailures

1. 和 `LimenNotReady` 一样的卷检查，但副本还在服务。
2. 每一次失败的写入，都是一笔没落盘的预算扣减或限流令牌。多副本时意味着这个窗口内限额
   被少执行了——写进事件记录，而不是偷偷"重置状态"把它抹掉。

### LimenStateFileGrowth

1. `lc $LIMEN/v1/state | jq '{bytes, entries, idempotency_keys, pruned}'`。
2. 涨但 `pruned` 不动，说明上限相对流量太高：调低 `LIMEN_STATE_MAX_IDEMPOTENCY_KEYS`；
   如果客户端是在几分钟内重试而不是几小时内，缩短 `LIMEN_STATE_IDEMPOTENCY_TTL_MS`。
3. 每次变更都要在锁内重写整个文件，所以体积同时也是延迟问题。50 MiB 是该动手的线，
   不是该慌的线。

### LimenErrorRateHigh

这里说的是内部失败，不是策略拒绝。

1. `lc $LIMEN/metrics | grep '^limen_errors_total'`，并在日志里找 error 级别的 `event`。
2. 常见原因：上游持续 5xx 打穿熔断阈值、审计盘满、高负载下状态锁超时。
3. 如果是上游原因，熔断器已经打开、请求会快速失败——用 `/readyz` 里的 `upstream`
   和服务商状态页确认。

### LimenP99LatencyHigh

1. 对比看板的 p50 和 p99。p50 平、只有 p99 飙，那是排队：状态锁或者审计写入。
2. `limen_state_write_errors_total` 和 `limen_audit_write_errors_total` 与延迟一起动，
   基本就是磁盘瓶颈。
3. 看上游：`deadline_ms` 会切断调用，所以慢服务商表现为 `limen_deadline_exceeded_total`
   而不是延迟。没有 deadline 超时却在涨的延迟，问题在网关自己这段。

### LimenAuthFailureSpike

1. 最近一小时有没有做过轮换？`lc "$LIMEN/v1/audit/changes?limit=20" | jq`，找 `security.reload`。
2. 最常见原因是客户端还在发退休的 token：把旧 token 放进 `previous_tokens`、重载、
   等客户端迁移完再删掉。
3. 没有轮换、且失败来自单一来源：按探测处理。网关只在
   `limen_auth_failures_total` 里计数，从不记录被提交的值。

### LimenDenyRateHigh

1. `lc "$LIMEN/v1/audit/changes?limit=20" | jq` —— 是否有策略或工具图变更随重启落地了？
2. `lc $LIMEN/v1/agents | jq` —— 单个 Agent 拒绝率高是客户端配错了（scope 不对、
   工具不在图里）；所有 Agent 一起高是策略问题。
3. 抽样看原因：`lc "$LIMEN/v1/audit/trail?limit=5" | jq '.entries[] | {decision, reason}'`。
   为了消警把策略放松，是执行边界失效的标准开场。

### LimenCostDivergence

1. `lc $LIMEN/v1/usage | jq '{settled_cost_usd, estimated_cost_usd, cost_divergences, cost_divergence_usd}'`。
2. 把 `models[]` 里的单价和服务商当前价目表对一遍。价格表过期是最常见原因。
3. 预算扣的是结算金额，所以即使估算错了，限额本身是对的。这条告警是报表问题，不是执行问题。

### LimenBudgetOverruns

1. `lc $LIMEN/v1/budgets | jq` —— 是哪个 Agent。
2. 预检用的是调用方声明的 `input_tokens` / `expected_output_tokens`，服务商随后报的是真实
   数量。经常超的 Agent，是估算过于乐观：改客户端声明，或者有意识地提高限额。

### LimenDeadlineExceeded

1. `lc $LIMEN/v1/usage | jq '.deadline_exceeded'`。
2. 这一轮在 `deadline_ms` 被切断，客户端看到的是 deny，但上游已经跑完、用量也已结算。
   成本在涨，客户端什么也没拿到。
3. 要么服务商比 deadline 允许的慢，要么 deadline 对这个模型不现实。改其中一个，
   不要删掉 deadline。

## 日常操作

### 滚动重启

1. 发 `SIGTERM` 让副本排空：`/readyz` 立刻返回 `503`，`/healthz` 在宽限窗口内继续
   `200`，在飞请求最多再获得 20 秒。
2. 新副本接流量之前，确认它报的 `policy_digest` 和 `graph_digest`（`/v1/version`）一致。
   摘要不一致，说明配置只生效了一半。

### 凭据轮换

见 README 的"不发布就能轮换凭据"。简述：把新 token 设为生效、旧 token 放进
`previous_tokens`，`POST /v1/admin/reload`（或 `kill -HUP`），客户端迁移完再删旧 token
并再次重载。

### 策略或工具图变更

按设计不做热加载。改配置、重启一个副本，然后看 `/v1/version` 的新摘要和
`/v1/audit/verify` 的链是否连续。启动时的 golden gate 在监听器打开之前运行；它失败
进程就起不来，老副本继续服务。

### 扩副本

`state.replicas` 必须和实际情况一致，每个副本都要有 `state.shared_path` 和
`audit_log_path`。`replicas > 1` 而没有共享路径时网关会拒绝启动——每个副本各算一份的
预算不叫预算。

## 验证审计轨迹

```bash
lc $LIMEN/v1/audit/verify | jq
# {"ok":true,"source":"file","checked":1042,"first_break":null,"signatures_checked":1042}
```

`ok: false` 并给出 `first_break` 序号，说明链在该处被编辑、重排或截断。保留文件、不要
重写它，并把断点之后的所有条目都视为未验证。

## 升级时要带的信息

- `/v1/version`（构建标识 + 策略/工具图摘要）
- 带 operator 凭据的 `/readyz`
- `/v1/state`、`/v1/audit/status`
- 告警的时间窗口和对应日志行（`event` 字段、`x-request-id`）
- 如果涉及审计，附上 `/v1/audit/verify` 的输出
