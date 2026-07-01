package com.github.auties00.warden;

/**
 * The root of every reason a passkey ceremony can fail to yield an assertion.
 *
 * <p>This is a <em>sealed</em> checked exception, so the failure modes form a closed set the caller can handle
 * exhaustively, for example with a {@code switch}:
 * {@snippet :
 * try {
 *     var assertion = authenticator.getAssertion(request, windowHandle);
 *     // ... use the assertion ...
 * } catch (PasskeyException failure) {
 *     switch (failure) {
 *         case PasskeyNotAllowedException notAllowed -> // cancelled, timed out, or no usable credential
 *         case PasskeyConstraintException constraint -> // user verification could not be satisfied
 *         case PasskeyFailedException failed         -> // a genuine platform failure
 *         case PasskeyUnavailableException down      -> // the backend could not be initialised
 *     }
 * }
 * }
 *
 * <p>The permitted subtypes split into the expected "no assertion, but nothing went technically wrong"
 * outcomes ({@link PasskeyNotAllowedException} and its leaves) and the genuine failures
 * ({@link PasskeyConstraintException}, {@link PasskeyFailedException}, {@link PasskeyUnavailableException}).
 */
public sealed abstract class PasskeyException extends Exception
        permits PasskeyNotAllowedException, PasskeyConstraintException, PasskeyFailedException,
        PasskeyUnavailableException {
    /**
     * Constructs an exception with the given detail message.
     *
     * @param message the detail message
     */
    PasskeyException(String message) {
        super(message);
    }

    /**
     * Constructs an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    PasskeyException(String message, Throwable cause) {
        super(message, cause);
    }
}
