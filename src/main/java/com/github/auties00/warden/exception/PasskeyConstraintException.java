package com.github.auties00.warden.exception;
import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.UserVerification;

/**
 * A constraint the request expressed could not be satisfied, most often the requested user verification.
 *
 * <p>This is how {@link UserVerification} interacts with the failure model. When a request asks for
 * {@link UserVerification#REQUIRED} but the authenticator cannot verify the user, because it has no PIN set, no
 * biometric enrolled, or user verification has been blocked after too many failures, the ceremony fails with a
 * constraint error rather than producing an unverified assertion. {@link UserVerification#PREFERRED} and
 * {@link UserVerification#DISCOURAGED} never raise this: they do not force verification, so the assertion
 * simply carries whatever the authenticator chose to do (inspect the user-verified flag in
 * {@link PasskeyAssertion#authenticatorData()} if you need to know). Maps to WebAuthn's {@code ConstraintError}
 * on Windows and to the PIN/UV status codes on Linux.
 *
 * @apiNote Warden never collects a PIN itself; if an authenticator requires a PIN to verify the user and has no
 * built-in biometric, satisfying {@link UserVerification#REQUIRED} is impossible and surfaces here.
 */
public final class PasskeyConstraintException extends PasskeyException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    public PasskeyConstraintException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public PasskeyConstraintException(String message, Throwable cause) {
        super(message, cause);
    }
}
