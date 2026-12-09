package com.riemann.limen.sdk;

/** What a caller should do when the gateway cannot be reached or answers unusably. */
public enum FailurePolicy {
    /** Reject the tool call. Recommended for production. */
    FAIL_CLOSED,
    /** Allow the tool call, with {@link Decision#degraded()} set to true. */
    FAIL_OPEN
}
