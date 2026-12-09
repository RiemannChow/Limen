package com.riemann.limen.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

/** HTTP client for the Limen gateway. Thread-safe; create one per process. */
public final class LimenClient {

    private final HttpClient http;
    private final String baseUrl;
    private final String token;
    private final Duration timeout;
    private final FailurePolicy failurePolicy;
    private final ObjectMapper mapper;

    private LimenClient(Builder b) {
        String normalized = b.baseUrl.trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        URI.create(normalized);
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException("baseUrl is required");
        }
        if (b.timeout.isZero() || b.timeout.isNegative()) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        this.baseUrl = normalized;
        this.token = b.token;
        this.timeout = b.timeout;
        this.failurePolicy = b.failurePolicy;
        this.mapper = b.mapper;
        this.http = HttpClient.newBuilder()
                .connectTimeout(b.connectTimeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Synchronous decision call. Returns a degraded decision instead of throwing. */
    public Decision decide(AgentTurn turn) {
        Objects.requireNonNull(turn, "turn");
        HttpRequest request = decisionRequest(turn);
        try {
            return decode(http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return degraded("interrupted while calling Limen");
        } catch (Exception e) {
            return degraded(describe(e));
        }
    }

    /** Same semantics as {@link #decide(AgentTurn)} without blocking the caller thread. */
    public CompletableFuture<Decision> decideAsync(AgentTurn turn) {
        Objects.requireNonNull(turn, "turn");
        HttpRequest request = decisionRequest(turn);
        return http.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
                .handle((response, error) -> {
                    if (error != null) {
                        Throwable cause = error.getCause() == null ? error : error.getCause();
                        if (cause instanceof InterruptedException) {
                            Thread.currentThread().interrupt();
                        }
                        return degraded(describe(cause));
                    }
                    return decode(response);
                });
    }

    /** Hash-chain verification report. Throws when the gateway is unreachable. */
    public JsonNode verifyAudit() {
        return getJson("/v1/audit/verify");
    }

    /** Most recent recorded state changes, oldest first. */
    public JsonNode recentChanges(int limit) {
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be positive");
        }
        return getJson("/v1/audit/changes?limit=" + limit);
    }

    private HttpRequest decisionRequest(AgentTurn turn) {
        ObjectNode body = mapper.createObjectNode();
        body.put("agent_id", turn.agentId());
        body.put("session_id", turn.sessionId());
        body.put("intent", turn.intent());
        body.put("prompt_prefix", turn.promptPrefix());
        body.put("input_tokens", turn.inputTokens());
        body.put("expected_output_tokens", turn.expectedOutputTokens());
        body.put("deadline_ms", turn.deadlineMs());
        if (turn.tenant() != null && !turn.tenant().isBlank()) {
            body.put("tenant", turn.tenant());
        }
        ArrayNode calls = body.putArray("tool_calls");
        for (ToolCall call : turn.toolCalls()) {
            ObjectNode node = calls.addObject();
            node.put("tool", call.tool());
            node.set("arguments", mapper.valueToTree(call.arguments()));
            if (call.purpose() != null) {
                node.put("purpose", call.purpose());
            }
        }
        ObjectNode labels = body.putObject("labels");
        turn.labels().forEach(labels::put);

        HttpRequest.Builder request = HttpRequest.newBuilder(uri("/v1/invoke"))
                .timeout(timeout)
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8));
        applyAuth(request);
        if (turn.requestId() != null && !turn.requestId().isBlank()) {
            request.header("x-request-id", turn.requestId());
        }
        return request.build();
    }

    private JsonNode getJson(String path) {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri(path))
                .timeout(timeout)
                .header("accept", "application/json")
                .GET();
        applyAuth(request);
        try {
            HttpResponse<String> response =
                    http.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new LimenException("Limen returned HTTP " + response.statusCode() + " for " + path);
            }
            return mapper.readTree(response.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LimenException("interrupted while calling Limen", e);
        } catch (LimenException e) {
            throw e;
        } catch (Exception e) {
            throw new LimenException("Limen call failed: " + describe(e), e);
        }
    }

    private void applyAuth(HttpRequest.Builder request) {
        if (token != null && !token.isBlank()) {
            request.header("authorization", "Bearer " + token);
        }
    }

    private URI uri(String path) {
        return URI.create(baseUrl + path);
    }

    private Decision decode(HttpResponse<String> response) {
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            return degraded("Limen returned HTTP " + status);
        }
        try {
            JsonNode root = mapper.readTree(response.body());
            if (root == null || !root.isObject()) {
                return protocolDeny("malformed Limen response");
            }
            String wire = text(root, "decision");
            Verdict verdict = Verdict.fromWire(wire);
            if (verdict == null) {
                return protocolDeny("unknown Limen decision: " + wire);
            }
            return new Decision(
                    verdict,
                    text(root, "reason"),
                    text(root, "trace_id"),
                    text(root, "task_id"),
                    strings(root.get("active_tools")),
                    route(root.get("route")),
                    root,
                    false);
        } catch (Exception e) {
            return protocolDeny("malformed Limen response: " + describe(e));
        }
    }

    /** An unusable response is a protocol violation, never a reason to allow. */
    private Decision protocolDeny(String reason) {
        return new Decision(Verdict.DENY, reason, "", "", List.of(), null, null, true);
    }

    private Decision degraded(String reason) {
        Verdict verdict = failurePolicy == FailurePolicy.FAIL_OPEN ? Verdict.ALLOW : Verdict.DENY;
        return new Decision(verdict, reason, "", "", List.of(), null, null, true);
    }

    private String describe(Throwable error) {
        String message = error.getMessage();
        if (message == null) {
            return error.getClass().getSimpleName();
        }
        if (token != null && !token.isBlank()) {
            message = message.replace(token, "***");
        }
        return error.getClass().getSimpleName() + ": " + message;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? "" : value.asText();
    }

    private static List<String> strings(JsonNode node) {
        if (node == null || !node.isArray()) {
            return List.of();
        }
        List<String> values = new ArrayList<>();
        node.forEach(value -> values.add(value.asText()));
        return List.copyOf(values);
    }

    private static Decision.Route route(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        return new Decision.Route(
                text(node, "model_id"),
                text(node, "cache_action"),
                node.path("cached_tokens").asLong(),
                node.path("estimated_input_cost_usd").asDouble(),
                node.path("estimated_output_cost_usd").asDouble(),
                node.path("estimated_ttft_ms").asDouble(),
                text(node, "explanation"));
    }

    @Override
    public String toString() {
        String credential = token == null || token.isBlank() ? "none" : "***";
        return "LimenClient[baseUrl=" + baseUrl
                + ", token=" + credential
                + ", timeout=" + timeout
                + ", failurePolicy=" + failurePolicy + "]";
    }

    public static final class Builder {
        private String baseUrl = "http://127.0.0.1:8080";
        private String token;
        private Duration timeout = Duration.ofMillis(300);
        private Duration connectTimeout = Duration.ofMillis(200);
        private FailurePolicy failurePolicy = FailurePolicy.FAIL_CLOSED;
        private ObjectMapper mapper = new ObjectMapper();

        public Builder baseUrl(String value) { this.baseUrl = value; return this; }
        public Builder token(String value) { this.token = value; return this; }
        public Builder timeout(Duration value) { this.timeout = value; return this; }
        public Builder connectTimeout(Duration value) { this.connectTimeout = value; return this; }
        public Builder failurePolicy(FailurePolicy value) { this.failurePolicy = value; return this; }
        public Builder objectMapper(ObjectMapper value) { this.mapper = value; return this; }

        public LimenClient build() {
            Objects.requireNonNull(baseUrl, "baseUrl");
            Objects.requireNonNull(timeout, "timeout");
            Objects.requireNonNull(connectTimeout, "connectTimeout");
            Objects.requireNonNull(failurePolicy, "failurePolicy");
            Objects.requireNonNull(mapper, "objectMapper");
            return new LimenClient(this);
        }
    }
}
