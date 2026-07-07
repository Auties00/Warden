package com.github.auties00.warden.exception;

/**
 * The user cancelled or dismissed the passkey prompt.
 *
 * <p>Thrown where the platform reports cancellation distinctly: macOS ({@code ASAuthorizationError.canceled})
 * and Linux (the authenticator reporting the operation was declined). On Windows, which folds cancellation
 * into the {@link PasskeyNotAllowedException} bucket, the base type is thrown instead.
 */
public final class PasskeyCancelledException extends PasskeyNotAllowedException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    public PasskeyCancelledException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public PasskeyCancelledException(String message, Throwable cause) {
        super(message, cause);
    }
}
