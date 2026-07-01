package com.github.auties00.warden;

/**
 * The platform's native passkey service could not be initialised: its system library is missing, an entry
 * point could not be resolved, or the runtime cannot reach the credential service.
 *
 * <p>This is the failure {@link WardenAuthenticator#create()} raises when a backend exists for the host but
 * cannot come up. It signals an environment problem rather than a per-ceremony outcome, so it is distinct from
 * the {@link UnsupportedOperationException} {@code create()} throws on a platform that has no backend at all.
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
