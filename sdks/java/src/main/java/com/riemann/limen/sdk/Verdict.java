package com.riemann.limen.sdk;

/** The three outcomes of a Limen decision. */
public enum Verdict {
    ALLOW,
    ESCALATE,
    DENY;

    /** Whether the tool may be entered. ESCALATE keeps the tool's own approval flow. */
    public boolean permitsTool() {
        return this == ALLOW || this == ESCALATE;
    }

    /** Unknown wire values are treated as deny, never as allow. */
    public static Verdict fromWire(String value) {
        if (value == null) {
            return null;
        }
        return switch (value.trim().toLowerCase(java.util.Locale.ROOT)) {
            case "allow" -> ALLOW;
            case "escalate" -> ESCALATE;
            case "deny" -> DENY;
            default -> null;
        };
    }
}
