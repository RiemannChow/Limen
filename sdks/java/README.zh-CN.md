# limen-sdk-java

Limen 网关的 Java 17+ 客户端。运行时只有一个依赖（Jackson），底层用 `java.net.http`，可用于 Spring Boot、普通 JDK 服务，以及 AgentScope 风格的工具包装层。

## 构建与安装

目前尚未发布到远端仓库：

```bash
mvn -f sdks/java/pom.xml install
```

```xml
<dependency>
  <groupId>com.riemann.limen</groupId>
  <artifactId>limen-sdk-java</artifactId>
  <version>0.1.0</version>
</dependency>
```

## 快速开始

```java
LimenClient limen = LimenClient.builder()
        .baseUrl("http://127.0.0.1:8080")
        .token(System.getenv("LIMEN_TOKEN"))
        .timeout(Duration.ofMillis(250))
        .failurePolicy(FailurePolicy.FAIL_CLOSED)
        .build();

Decision decision = limen.decide(AgentTurn.builder()
        .agentId("seek-react-agent")
        .sessionId(conversationId)          // 会话内保持稳定
        .requestId(requestId)               // 作为 x-request-id 透传
        .label("caller", userId)
        .toolCall(ToolCall.of(toolName, arguments))
        .build());

switch (decision.verdict()) {
    case ALLOW -> delegate.callAsync(param);
    case ESCALATE -> delegate.callAsync(param); // 工具内部仍走自己的审批
    case DENY -> blocked(decision.reason(), decision.traceId());
}
```

调用方是响应式链路时用 `decideAsync(turn)`，降级语义完全一致。

## 行为约定

| 场景 | 结果 |
| --- | --- |
| `allow` / `escalate` / `deny` | 解析为 `Verdict`，保留 `trace_id` 与 `route` |
| 网络故障或非 2xx | `degraded = true`；`FAIL_CLOSED` 拒绝，`FAIL_OPEN` 放行 |
| 未知 decision 字符串或 JSON 损坏 | 一律拒绝，即使配置了 `FAIL_OPEN` |
| 超时 | 默认 300 ms，连接超时 200 ms |

`Decision.raw()` 保留完整网关响应便于记录。`toString()` 永不输出 token。

没有自动重试：`/v1/invoke` 会改变会话状态，重放超时请求可能重复计入预算。

## 审计辅助方法

```java
JsonNode report = limen.verifyAudit();       // report.path("ok").asBoolean()
JsonNode changes = limen.recentChanges(20);  // 状态变更，由旧到新
```

这类查询失败时抛 `LimenException`，因为运维查询没有安全的降级值。

## 测试

```bash
mvn -f sdks/java/pom.xml verify
```

测试基于 JDK 内置 HTTP Server，无需启动网关进程。
