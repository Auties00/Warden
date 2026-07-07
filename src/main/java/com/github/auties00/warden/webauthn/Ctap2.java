package com.github.auties00.warden.webauthn;

import com.github.auties00.warden.exception.PasskeyCancelledException;
import com.github.auties00.warden.exception.PasskeyConstraintException;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNoCredentialException;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;

/**
 * The transport-independent CTAP2 protocol bits shared by every backend that speaks CTAP directly (the macOS
 * IOKit security-key path and the hybrid tunnel): the {@code authenticatorGetAssertion} command byte and the
 * mapping of a non-zero CTAP status to an exception. The request and response themselves are data models that
 * serialise themselves, {@link Ctap2GetAssertionRequest} and {@link Ctap2GetAssertionResponse}.
 */
public final class Ctap2 {
    private static final System.Logger LOG = Log.get(Ctap2.class);

    /** The {@code authenticatorGetAssertion} command byte. */
    public static final int GET_ASSERTION = 0x02;

    // CTAP2 status codes, named as libfido2 exposes them (FIDO_ERR_*).
    private static final int ERR_OPERATION_DENIED = 0x27;
    private static final int ERR_KEEPALIVE_CANCEL = 0x2d;
    private static final int ERR_NO_CREDENTIALS = 0x2e;
    private static final int ERR_USER_ACTION_TIMEOUT = 0x2f;
    private static final int ERR_PIN_INVALID = 0x31;
    private static final int ERR_PIN_BLOCKED = 0x32;
    private static final int ERR_PIN_AUTH_BLOCKED = 0x34;
    private static final int ERR_PIN_REQUIRED = 0x36;
    private static final int ERR_ACTION_TIMEOUT = 0x3a;
    private static final int ERR_UV_INVALID = 0x3c;
    private static final int ERR_UV_BLOCKED = 0x3f;

    private Ctap2() {
        throw new AssertionError("No instances");
    }

    /**
     * Maps a non-zero CTAP2 status byte to the matching exception (the codes are the same {@code libfido2}
     * exposes as {@code FIDO_ERR_*}).
     */
    public static PasskeyException error(int status) {
        LOG.log(Level.TRACE, () -> "Mapping non-zero CTAP status byte 0x" + Integer.toHexString(status));
        var message = "the authenticator returned CTAP error 0x" + Integer.toHexString(status);
        return switch (status) {
            case ERR_OPERATION_DENIED, ERR_KEEPALIVE_CANCEL -> new PasskeyCancelledException(message);
            case ERR_USER_ACTION_TIMEOUT, ERR_ACTION_TIMEOUT -> new PasskeyTimedOutException(message);
            case ERR_NO_CREDENTIALS -> new PasskeyNoCredentialException(message);
            case ERR_PIN_INVALID, ERR_PIN_BLOCKED, ERR_PIN_AUTH_BLOCKED, ERR_PIN_REQUIRED, ERR_UV_INVALID,
                 ERR_UV_BLOCKED -> new PasskeyConstraintException(message);
            default -> new PasskeyFailedException(message);
        };
    }
}
