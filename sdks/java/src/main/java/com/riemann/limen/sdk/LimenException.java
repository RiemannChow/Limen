package com.riemann.limen.sdk;

/** Raised by administrative SDK calls; decision calls degrade instead of throwing. */
public class LimenException extends RuntimeException {

    public LimenException(String message) {
        super(message);
    }

    public LimenException(String message, Throwable cause) {
        super(message, cause);
    }
}
