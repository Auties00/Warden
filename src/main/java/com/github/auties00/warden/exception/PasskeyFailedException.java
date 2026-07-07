package com.github.auties00.warden.exception;

/**
 * The ceremony failed for a genuine reason that is neither a user decision nor a missing backend: a malformed
 * request, an authenticator or transport error, or any platform failure Warden does not model more
 * specifically.
 */
public final class PasskeyFailedException extends PasskeyException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    public PasskeyFailedException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public PasskeyFailedException(String message, Throwable cause) {
        super(message, cause);
    }
}
