package com.github.auties00.warden.exception;
import com.github.auties00.warden.WardenAuthenticator;

/**
 * A native passkey transport cannot be used here: the backend's system library is missing or could not be
 * initialised, or the requested transport is not available (or not yet implemented) on this platform.
 *
 * <p>{@link WardenAuthenticator#create()} raises it when a backend exists for the host but cannot come up; a
 * {@code get…Assertion} method raises it when the requested transport is unavailable on this platform. Either
 * way it signals an environment problem, distinct from the {@link UnsupportedOperationException}
 * {@code create()} throws on a platform that has no backend at all.
 */
public final class PasskeyUnavailableException extends PasskeyException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    public PasskeyUnavailableException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public PasskeyUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
