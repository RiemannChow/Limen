# limen-sdk-java

Java 17+ client for the Limen gateway. One runtime dependency (Jackson). It uses `java.net.http`, so it works in Spring Boot, plain JDK services, and AgentScope-style tool wrappers.

## Build and install

The artifact is not published to a remote repository yet:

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

## Quick start

```java
LimenClient limen = LimenClient.builder()
        .baseUrl("http://127.0.0.1:8080")
        .token(System.getenv("LIMEN_TOKEN"))
        .timeout(Duration.ofMillis(250))
        .failurePolicy(FailurePolicy.FAIL_CLOSED)
        .build();

Decision decision = limen.decide(AgentTurn.builder()
        .agentId("seek-react-agent")
        .sessionId(conversationId)          // stable for the conversation
        .requestId(requestId)               // propagated as x-request-id
        .label("caller", userId)
        .toolCall(ToolCall.of(toolName, arguments))
        .build());

switch (decision.verdict()) {
    case ALLOW -> delegate.callAsync(param);
    case ESCALATE -> delegate.callAsync(param); // tool keeps its own approval flow
    case DENY -> blocked(decision.reason(), decision.traceId());
}
```

Use `decideAsync(turn)` when the caller is reactive; it has the same degradation semantics.

## Behaviour

| Situation | Result |
| --- | --- |
| `allow` / `escalate` / `deny` | Decoded as `Verdict`, with `trace_id` and `route` preserved |
| Transport error or non-2xx | `degraded = true`; `FAIL_CLOSED` denies, `FAIL_OPEN` allows |
| Unknown decision string or malformed JSON | Always denies, even with `FAIL_OPEN` |
| Timeout | Defaults to 300 ms; connect timeout 200 ms |

`Decision.raw()` keeps the full gateway response for logging. `toString()` never prints the token.

There are no automatic retries: `/v1/invoke` mutates session state, so replaying a timed-out call can double-count budgets.

## Audit helpers

```java
JsonNode report = limen.verifyAudit();       // read report.path("ok").asBoolean()
JsonNode changes = limen.recentChanges(20);  // state mutations, oldest first
```

These throw `LimenException` on failure because an operator query has no safe degraded value.

## Tests

```bash
mvn -f sdks/java/pom.xml verify
```

Tests run against a local JDK HTTP server; no gateway process is needed.
