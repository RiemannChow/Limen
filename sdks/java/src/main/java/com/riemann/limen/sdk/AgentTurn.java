package com.riemann.limen.sdk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Everything the gateway needs for one decision. Immutable after build. */
public final class AgentTurn {

    private final String agentId;
    private final String sessionId;
    private final String intent;
    private final String promptPrefix;
    private final String tenant;
    private final String requestId;
    private final List<ToolCall> toolCalls;
    private final long inputTokens;
    private final long expectedOutputTokens;
    private final long deadlineMs;
    private final Map<String, String> labels;

    private AgentTurn(Builder b) {
        this.agentId = b.agentId;
        this.sessionId = b.sessionId;
        this.intent = b.intent;
        this.promptPrefix = b.promptPrefix;
        this.tenant = b.tenant;
        this.requestId = b.requestId;
        this.toolCalls = List.copyOf(b.toolCalls);
        this.inputTokens = b.inputTokens;
        this.expectedOutputTokens = b.expectedOutputTokens;
        this.deadlineMs = b.deadlineMs;
        this.labels = Collections.unmodifiableMap(new LinkedHashMap<>(b.labels));
    }

    public String agentId() { return agentId; }
    public String sessionId() { return sessionId; }
    public String intent() { return intent; }
    public String promptPrefix() { return promptPrefix; }
    public String tenant() { return tenant; }
    public String requestId() { return requestId; }
    public List<ToolCall> toolCalls() { return toolCalls; }
    public long inputTokens() { return inputTokens; }
    public long expectedOutputTokens() { return expectedOutputTokens; }
    public long deadlineMs() { return deadlineMs; }
    public Map<String, String> labels() { return labels; }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String agentId;
        private String sessionId;
        private String intent = "";
        private String promptPrefix = "";
        private String tenant;
        private String requestId;
        private final List<ToolCall> toolCalls = new ArrayList<>();
        private long inputTokens = 2048;
        private long expectedOutputTokens = 512;
        private long deadlineMs = 4000;
        private final Map<String, String> labels = new LinkedHashMap<>();

        public Builder agentId(String value) { this.agentId = value; return this; }
        public Builder sessionId(String value) { this.sessionId = value; return this; }
        public Builder intent(String value) { this.intent = value == null ? "" : value; return this; }
        public Builder promptPrefix(String value) { this.promptPrefix = value == null ? "" : value; return this; }
        public Builder tenant(String value) { this.tenant = value; return this; }
        public Builder requestId(String value) { this.requestId = value; return this; }
        public Builder toolCall(ToolCall call) { this.toolCalls.add(call); return this; }
        public Builder toolCall(String tool, Map<String, Object> arguments) {
            return toolCall(ToolCall.of(tool, arguments));
        }
        public Builder inputTokens(long value) { this.inputTokens = value; return this; }
        public Builder expectedOutputTokens(long value) { this.expectedOutputTokens = value; return this; }
        public Builder deadlineMs(long value) { this.deadlineMs = value; return this; }
        public Builder label(String key, String value) { this.labels.put(key, value); return this; }

        public AgentTurn build() {
            if (agentId == null || agentId.isBlank()) {
                throw new IllegalArgumentException("agentId is required");
            }
            if (sessionId == null || sessionId.isBlank()) {
                throw new IllegalArgumentException("sessionId is required");
            }
            if (inputTokens < 0 || expectedOutputTokens < 0 || deadlineMs < 0) {
                throw new IllegalArgumentException("token counts and deadline must be non-negative");
            }
            return new AgentTurn(this);
        }
    }
}
