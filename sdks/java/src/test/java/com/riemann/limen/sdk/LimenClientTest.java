package com.riemann.limen.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class LimenClientTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private HttpServer server;
    private int port;
    private volatile String responseBody = "{\"decision\":\"allow\",\"reason\":\"ok\",\"trace_id\":\"tr-1\"}";
    private volatile int responseStatus = 200;
    private volatile long delayMs;
    private volatile String lastBody;
    private volatile Headers lastHeaders;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/invoke", exchange -> {
            lastHeaders = exchange.getRequestHeaders();
            lastBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (delayMs > 0) {
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            respond(exchange, responseStatus, responseBody);
        });
        server.createContext("/v1/audit/verify", exchange -> {
            lastHeaders = exchange.getRequestHeaders();
            respond(exchange, 200, "{\"ok\":true,\"checked\":2}");
        });
        server.createContext("/v1/audit/changes", exchange -> {
            lastHeaders = exchange.getRequestHeaders();
            respond(exchange, 200, "{\"count\":1,\"entries\":[]}");
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
        delayMs = 0;
        responseStatus = 200;
        responseBody = "{\"decision\":\"allow\",\"reason\":\"ok\",\"trace_id\":\"tr-1\"}";
    }

    @Test
    void mapsAllThreeVerdicts() {
        LimenClient client = client(FailurePolicy.FAIL_CLOSED);

        Decision allowed = client.decide(turn());
        assertEquals(Verdict.ALLOW, allowed.verdict());
        assertEquals("tr-1", allowed.traceId());
        assertTrue(allowed.permitsTool());
        assertFalse(allowed.degraded());

        responseBody = "{\"decision\":\"escalate\",\"reason\":\"approval required\"}";
        Decision escalated = client.decide(turn());
        assertEquals(Verdict.ESCALATE, escalated.verdict());
        assertTrue(escalated.permitsTool());

        responseBody = "{\"decision\":\"deny\",\"reason\":\"forbidden\"}";
        Decision denied = client.decide(turn());
        assertEquals(Verdict.DENY, denied.verdict());
        assertFalse(denied.permitsTool());
    }

    @Test
    void sendsFieldsCredentialsAndRequestId() throws IOException {
        LimenClient client = LimenClient.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .token("unit-secret")
                .build();
        AgentTurn turn = AgentTurn.builder()
                .agentId("seek-react-agent")
                .sessionId("conv-42")
                .intent("look up a book")
                .requestId("req-1")
                .label("caller", "alice")
                .toolCall(ToolCall.of("seek_book_search", Map.of("query", "rust")))
                .build();

        client.decide(turn);

        JsonNode body = MAPPER.readTree(lastBody);
        assertEquals("seek-react-agent", body.path("agent_id").asText());
        assertEquals("conv-42", body.path("session_id").asText());
        assertEquals("look up a book", body.path("intent").asText());
        assertEquals(2048, body.path("input_tokens").asLong());
        assertEquals(512, body.path("expected_output_tokens").asLong());
        assertEquals(4000, body.path("deadline_ms").asLong());
        assertEquals("seek_book_search", body.path("tool_calls").get(0).path("tool").asText());
        assertEquals("rust", body.path("tool_calls").get(0).path("arguments").path("query").asText());
        assertEquals("alice", body.path("labels").path("caller").asText());
        assertEquals("Bearer unit-secret", lastHeaders.getFirst("authorization"));
        assertEquals("req-1", lastHeaders.getFirst("x-request-id"));
    }

    @Test
    void failsClosedOnServerError() {
        responseStatus = 500;
        Decision decision = client(FailurePolicy.FAIL_CLOSED).decide(turn());
        assertEquals(Verdict.DENY, decision.verdict());
        assertTrue(decision.degraded());
        assertTrue(decision.reason().contains("HTTP 500"));
    }

    @Test
    void failsOpenOnlyWhenConfigured() {
        LimenClient client = LimenClient.builder()
                .baseUrl("http://127.0.0.1:1")
                .failurePolicy(FailurePolicy.FAIL_OPEN)
                .timeout(Duration.ofMillis(100))
                .connectTimeout(Duration.ofMillis(100))
                .build();
        Decision decision = client.decide(turn());
        assertEquals(Verdict.ALLOW, decision.verdict());
        assertTrue(decision.degraded());
    }

    @Test
    void timeoutDegradesToConfiguredPolicy() {
        delayMs = 600;
        LimenClient client = LimenClient.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .timeout(Duration.ofMillis(60))
                .build();
        Decision decision = client.decide(turn());
        assertEquals(Verdict.DENY, decision.verdict());
        assertTrue(decision.degraded());
    }

    @Test
    void unknownVerdictNeverAllows() {
        responseBody = "{\"decision\":\"maybe\"}";
        Decision decision = client(FailurePolicy.FAIL_OPEN).decide(turn());
        assertEquals(Verdict.DENY, decision.verdict());
        assertTrue(decision.reason().contains("unknown"));
    }

    @Test
    void tokenNeverAppearsInToString() {
        LimenClient client = LimenClient.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .token("do-not-print")
                .build();
        assertFalse(client.toString().contains("do-not-print"));
        assertTrue(client.toString().contains("token=***"));
    }

    @Test
    void auditHelpersUseTheSameCredential() {
        LimenClient client = LimenClient.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .token("audit-token")
                .build();
        assertTrue(client.verifyAudit().path("ok").asBoolean());
        assertEquals(1, client.recentChanges(5).path("count").asInt());
        assertEquals("Bearer audit-token", lastHeaders.getFirst("authorization"));
        assertThrows(IllegalArgumentException.class, () -> client.recentChanges(0));
    }

    @Test
    void asyncDecisionMatchesSyncSemantics() throws Exception {
        Decision decision = client(FailurePolicy.FAIL_CLOSED)
                .decideAsync(turn())
                .get(2, TimeUnit.SECONDS);
        assertEquals(Verdict.ALLOW, decision.verdict());
        assertFalse(decision.degraded());
    }

    @Test
    void turnRequiresIdentity() {
        assertThrows(IllegalArgumentException.class,
                () -> AgentTurn.builder().sessionId("s").build());
        assertThrows(IllegalArgumentException.class,
                () -> AgentTurn.builder().agentId("a").build());
    }

    private LimenClient client(FailurePolicy policy) {
        return LimenClient.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .failurePolicy(policy)
                .build();
    }

    private static AgentTurn turn() {
        return AgentTurn.builder()
                .agentId("seek-react-agent")
                .sessionId("conv-1")
                .toolCall(ToolCall.of("seek_book_search"))
                .build();
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("content-type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
