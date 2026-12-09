package com.riemann.limen.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;

/** A decoded gateway decision. */
public record Decision(
        Verdict verdict,
        String reason,
        String traceId,
        String taskId,
        List<String> activeTools,
        Route route,
        JsonNode raw,
        boolean degraded) {

    /** True for ALLOW and ESCALATE. ESCALATE still requires the tool's own approval. */
    public boolean permitsTool() {
        return verdict != null && verdict.permitsTool();
    }

    /** The model/KV route chosen by the gateway, when present. */
    public record Route(
            String modelId,
            String cacheAction,
            long cachedTokens,
            double estimatedInputCostUsd,
            double estimatedOutputCostUsd,
            double estimatedTtftMs,
            String explanation) {}
}
