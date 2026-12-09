package com.riemann.limen.sdk;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** One intended tool invocation. */
public record ToolCall(String tool, Map<String, Object> arguments, String purpose) {

    public ToolCall {
        if (tool == null || tool.isBlank()) {
            throw new IllegalArgumentException("tool is required");
        }
        arguments = arguments == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(arguments));
    }

    public static ToolCall of(String tool) {
        return new ToolCall(tool, Map.of(), null);
    }

    public static ToolCall of(String tool, Map<String, Object> arguments) {
        return new ToolCall(tool, arguments, null);
    }
}
