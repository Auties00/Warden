package com.github.auties00.warden.internal;

import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.PasskeyCancelledException;
import com.github.auties00.warden.PasskeyConstraintException;
import com.github.auties00.warden.PasskeyException;
import com.github.auties00.warden.PasskeyFailedException;
import com.github.auties00.warden.PasskeyNoCredentialException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.PasskeyTimedOutException;
import com.github.auties00.warden.PasskeyUnavailableException;
import com.github.auties00.warden.UserVerification;
import com.github.auties00.warden.internal.bindings.linux.Fido2;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

/**
 * Linux passkey backend, driving a FIDO2 authenticator through {@code libfido2} via the {@link Fido2}
 * binding.
 *
 * <p>Linux has no platform credential store the way Windows and macOS do, so this backend speaks CTAP2 to a
 * roaming or hybrid authenticator: it enumerates connected FIDO devices, opens the first, and asks it to sign
 * the assertion. {@link #assertWith} hands {@code libfido2} the SHA-256 of {@code clientDataJSON} (the library
 * signs over the hash directly) and reads the raw authenticator data, signature, credential id, user handle,
 * and optional hmac-secret output back out.
 *
 * @implNote The user gesture (touch, PIN, biometric) is enforced by the authenticator itself; this backend
 * passes no PIN and lets the device prompt. With no device connected the assertion fails cleanly with a
 * {@link PasskeyException} rather than blocking. Requires {@code libfido2} 1.7+ for the raw authenticator-data
 * accessors.
 */
final class LinuxPasskeyAuthenticator extends BasePasskeyAuthenticator {
    private static final long MAX_DEVICES = 8;

    /**
     * The fixed label the WebAuthn PRF extension prepends to the evaluation input before hashing it into the
     * hmac-secret salt.
     */
    private static final byte[] PRF_LABEL = "WebAuthn PRF".getBytes(StandardCharsets.UTF_8);

    /**
     * Constructs the backend, loading {@code libfido2} and initialising it.
     *
     * @throws PasskeyException if {@code libfido2} cannot be loaded
     */
    LinuxPasskeyAuthenticator() throws PasskeyException {
        super(Platform.LINUX);
        try {
            System.loadLibrary("fido2");
            Fido2.fido_init(0);
        } catch (Throwable throwable) {
            throw new PasskeyUnavailableException("libfido2 is unavailable", throwable);
        }
    }

    @Override
    PasskeyAssertion assertWith(PasskeyRequest request, byte[] clientDataJson, long nativeWindowHandle)
            throws PasskeyException {
        // libfido2 talks to the device directly; there is no window to anchor, so nativeWindowHandle is unused.
        try (var arena = Arena.ofConfined()) {
            var devicePath = firstDevicePath(arena);
            var assertHandle = Fido2.fido_assert_new();
            if (assertHandle.address() == 0) {
                throw new PasskeyFailedException("fido_assert_new failed");
            }
            var devHandle = Fido2.fido_dev_new();
            if (devHandle.address() == 0) {
                free(arena, Fido2::fido_assert_free, assertHandle);
                throw new PasskeyFailedException("fido_dev_new failed");
            }
            try {
                return runAssertion(arena, request, clientDataJson, devicePath, assertHandle, devHandle);
            } finally {
                free(arena, Fido2::fido_assert_free, assertHandle);
                free(arena, Fido2::fido_dev_free, devHandle);
            }
        }
    }

    /**
     * Configures the assertion, opens the device, runs the ceremony, and maps the result.
     */
    private PasskeyAssertion runAssertion(Arena arena, PasskeyRequest request, byte[] clientDataJson,
                                          String devicePath, MemorySegment assertHandle, MemorySegment devHandle)
            throws PasskeyException {
        var clientDataHash = ClientData.sha256(clientDataJson);
        check(Fido2.fido_assert_set_rp(assertHandle, cString(arena, request.relyingPartyId())), "fido_assert_set_rp");
        check(Fido2.fido_assert_set_clientdata_hash(assertHandle, bytes(arena, clientDataHash), clientDataHash.length),
                "fido_assert_set_clientdata_hash");
        for (var id : request.allowedCredentialIds()) {
            check(Fido2.fido_assert_allow_cred(assertHandle, bytes(arena, id), id.length), "fido_assert_allow_cred");
        }
        check(Fido2.fido_assert_set_uv(assertHandle, userVerification(request.userVerification())), "fido_assert_set_uv");

        var prfEvalFirst = request.prfEvalFirst();
        if (prfEvalFirst != null) {
            check(Fido2.fido_assert_set_extensions(assertHandle, Fido2.FIDO_EXT_HMAC_SECRET()), "fido_assert_set_extensions");
            var salt = prfSalt(prfEvalFirst);
            check(Fido2.fido_assert_set_hmac_salt(assertHandle, bytes(arena, salt), salt.length), "fido_assert_set_hmac_salt");
        }

        check(Fido2.fido_dev_open(devHandle, cString(arena, devicePath)), "fido_dev_open");
        int status;
        try {
            status = Fido2.fido_dev_get_assert(devHandle, assertHandle, MemorySegment.NULL);
        } finally {
            Fido2.fido_dev_close(devHandle);
        }
        if (status != Fido2.FIDO_OK()) {
            throw assertionError(status);
        }
        if (Fido2.fido_assert_count(assertHandle) <= 0) {
            throw new PasskeyNoCredentialException("the authenticator returned no assertions");
        }
        var authenticatorData = read(Fido2.fido_assert_authdata_raw_ptr(assertHandle, 0),
                Fido2.fido_assert_authdata_raw_len(assertHandle, 0));
        var signature = read(Fido2.fido_assert_sig_ptr(assertHandle, 0), Fido2.fido_assert_sig_len(assertHandle, 0));
        var credentialId = read(Fido2.fido_assert_id_ptr(assertHandle, 0), Fido2.fido_assert_id_len(assertHandle, 0));
        var userHandle = read(Fido2.fido_assert_user_id_ptr(assertHandle, 0), Fido2.fido_assert_user_id_len(assertHandle, 0));
        byte[] prfOutput = prfEvalFirst == null ? null
                : read(Fido2.fido_assert_hmac_secret_ptr(assertHandle, 0), Fido2.fido_assert_hmac_secret_len(assertHandle, 0));

        var allowList = request.allowedCredentialIds();
        if (credentialId == null && allowList.length > 0) {
            credentialId = allowList[0];
        }
        if (credentialId == null) {
            throw new PasskeyFailedException("authenticator returned no credential id");
        }
        if (authenticatorData == null || signature == null) {
            throw new PasskeyFailedException("authenticator returned an incomplete assertion");
        }
        return new PasskeyAssertion(credentialId, authenticatorData, clientDataJson, signature,
                userHandle, prfOutput);
    }

    /**
     * Maps a failed {@code fido_dev_get_assert} status to the matching exception. The status values come from
     * {@link Fido2} as accessor methods, so this is an {@code if} chain rather than a {@code switch}.
     */
    private static PasskeyException assertionError(int status) {
        var message = "fido_dev_get_assert failed: " + strerror(status);
        if (status == Fido2.FIDO_ERR_OPERATION_DENIED() || status == Fido2.FIDO_ERR_KEEPALIVE_CANCEL()) {
            return new PasskeyCancelledException(message);
        }
        if (status == Fido2.FIDO_ERR_USER_ACTION_TIMEOUT() || status == Fido2.FIDO_ERR_ACTION_TIMEOUT()) {
            return new PasskeyTimedOutException(message);
        }
        if (status == Fido2.FIDO_ERR_NO_CREDENTIALS()) {
            return new PasskeyNoCredentialException(message);
        }
        if (status == Fido2.FIDO_ERR_PIN_REQUIRED() || status == Fido2.FIDO_ERR_PIN_INVALID()
                || status == Fido2.FIDO_ERR_PIN_BLOCKED() || status == Fido2.FIDO_ERR_PIN_AUTH_BLOCKED()
                || status == Fido2.FIDO_ERR_UV_BLOCKED() || status == Fido2.FIDO_ERR_UV_INVALID()) {
            return new PasskeyConstraintException(message);
        }
        return new PasskeyFailedException(message);
    }

    /**
     * Returns the device path of the first connected FIDO authenticator.
     *
     * @throws PasskeyException if none is connected or the manifest cannot be read
     */
    private String firstDevicePath(Arena arena) throws PasskeyException {
        var devList = Fido2.fido_dev_info_new(MAX_DEVICES);
        if (devList.address() == 0) {
            throw new PasskeyFailedException("fido_dev_info_new failed");
        }
        try {
            var found = arena.allocate(ValueLayout.JAVA_LONG);
            check(Fido2.fido_dev_info_manifest(devList, MAX_DEVICES, found), "fido_dev_info_manifest");
            if (found.get(ValueLayout.JAVA_LONG, 0) <= 0) {
                throw new PasskeyFailedException("no FIDO authenticator is connected");
            }
            var info = Fido2.fido_dev_info_ptr(devList, 0);
            var path = Fido2.fido_dev_info_path(info);
            if (path.address() == 0) {
                throw new PasskeyFailedException("the FIDO authenticator has no device path");
            }
            return path.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
        } finally {
            Fido2.fido_dev_info_free(addressCell(arena, devList), MAX_DEVICES);
        }
    }

    /**
     * Maps Warden's user-verification preference onto a {@code fido_opt_t}.
     */
    private static int userVerification(UserVerification userVerification) {
        return switch (userVerification) {
            case REQUIRED -> Fido2.FIDO_OPT_TRUE();
            case PREFERRED -> Fido2.FIDO_OPT_OMIT();
            case DISCOURAGED -> Fido2.FIDO_OPT_FALSE();
        };
    }

    /**
     * Maps the WebAuthn PRF evaluation input to the 32-byte hmac-secret salt:
     * {@code SHA-256("WebAuthn PRF" || 0x00 || input)}.
     */
    private static byte[] prfSalt(byte[] prfEvalFirst) {
        var salted = new byte[PRF_LABEL.length + 1 + prfEvalFirst.length];
        System.arraycopy(PRF_LABEL, 0, salted, 0, PRF_LABEL.length);
        salted[PRF_LABEL.length] = 0x00;
        System.arraycopy(prfEvalFirst, 0, salted, PRF_LABEL.length + 1, prfEvalFirst.length);
        return ClientData.sha256(salted);
    }

    /**
     * Throws if a libfido2 call did not return {@code FIDO_OK}.
     */
    private static void check(int status, String call) throws PasskeyException {
        if (status != Fido2.FIDO_OK()) {
            throw new PasskeyFailedException(call + " failed: " + strerror(status));
        }
    }

    /**
     * Returns the libfido2 error string for a status code.
     */
    private static String strerror(int status) {
        try {
            return Fido2.fido_strerr(status).reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
        } catch (Throwable throwable) {
            return "error " + status;
        }
    }

    /**
     * Copies a Java string into the arena as a UTF-8 C string.
     */
    private static MemorySegment cString(Arena arena, String value) {
        return arena.allocateFrom(value);
    }

    /**
     * Copies a Java byte array into the arena as a native buffer.
     */
    private static MemorySegment bytes(Arena arena, byte[] value) {
        return arena.allocateFrom(ValueLayout.JAVA_BYTE, value);
    }

    /**
     * Reads {@code length} bytes from a native pointer, returning {@code null} when the pointer is null or the
     * length is zero.
     */
    private static byte[] read(MemorySegment pointer, long length) {
        if (pointer.address() == 0 || length <= 0) {
            return null;
        }
        return pointer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
    }

    /**
     * Wraps a handle in a single-element pointer cell so the {@code *_free(T**)} functions can null it.
     */
    private static MemorySegment addressCell(Arena arena, MemorySegment handle) {
        var cell = arena.allocate(ValueLayout.ADDRESS);
        cell.set(ValueLayout.ADDRESS, 0, handle);
        return cell;
    }

    /**
     * Frees a handle through a {@code T** free} function.
     */
    private static void free(Arena arena, java.util.function.Consumer<MemorySegment> freeFunction, MemorySegment handle) {
        freeFunction.accept(addressCell(arena, handle));
    }
}
