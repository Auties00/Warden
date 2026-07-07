package com.github.auties00.warden.exception;

/**
 * The ceremony produced no assertion, but nothing went technically wrong: the user cancelled or dismissed the
 * prompt, the ceremony timed out, or no usable credential was available.
 *
 * <p>WebAuthn deliberately makes these three outcomes indistinguishable (all {@code NotAllowedError}) so a
 * relying party cannot probe for credential existence, and Windows honours that, reporting a single bucket. A
 * platform that <em>does</em> distinguish them, macOS for cancellation and Linux for all three, throws the
 * matching leaf ({@link PasskeyCancelledException}, {@link PasskeyTimedOutException},
 * {@link PasskeyNoCredentialException}); a platform that cannot throws this base type directly. Catch this type
 * to handle the whole bucket uniformly, or its leaves to react to the specific reason where it is known.
 */
public sealed class PasskeyNotAllowedException extends PasskeyException
        permits PasskeyCancelledException, PasskeyTimedOutException, PasskeyNoCredentialException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    public PasskeyNotAllowedException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public PasskeyNotAllowedException(String message, Throwable cause) {
        super(message, cause);
    }
}
