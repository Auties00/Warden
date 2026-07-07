package com.github.auties00.warden.exception;

/**
 * No usable credential was available for the request: the allow list matched nothing on this machine, or a
 * discoverable-credential request found no passkey for the relying party.
 *
 * <p>Thrown where the platform reports this distinctly (Linux). On Windows, which folds a missing credential
 * into the {@link PasskeyNotAllowedException} bucket to avoid leaking credential existence, the base type is
 * thrown instead.
 */
public final class PasskeyNoCredentialException extends PasskeyNotAllowedException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    public PasskeyNoCredentialException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public PasskeyNoCredentialException(String message, Throwable cause) {
        super(message, cause);
    }
}
