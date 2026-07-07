package com.github.auties00.warden.exception;

/**
 * The ceremony timed out before the user completed it.
 *
 * <p>Thrown where the platform reports a timeout distinctly (Linux, via the authenticator's action-timeout
 * status). On Windows, which folds timeout into the {@link PasskeyNotAllowedException} bucket, the base type is
 * thrown instead.
 */
public final class PasskeyTimedOutException extends PasskeyNotAllowedException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    public PasskeyTimedOutException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public PasskeyTimedOutException(String message, Throwable cause) {
        super(message, cause);
    }
}
