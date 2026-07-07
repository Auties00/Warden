package com.github.auties00.warden.backend.linux;
import com.github.auties00.warden.backend.BaseAuthenticator;
import com.github.auties00.warden.hybrid.HybridBleScanner;
import com.github.auties00.warden.webauthn.ClientData;

import com.github.auties00.warden.Authenticator;
import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.exception.PasskeyCancelledException;
import com.github.auties00.warden.exception.PasskeyConstraintException;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNoCredentialException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import com.github.auties00.warden.exception.PasskeyUnavailableException;
import com.github.auties00.warden.UserVerification;
import com.github.auties00.warden.backend.linux.bindings.Fido2;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Linux passkey backend, driving connected FIDO2 authenticators through {@code libfido2} via the {@link Fido2}
 * binding.
 *
 * <p>Linux has no platform credential store or system picker the way Windows and macOS do, so this backend only
 * reaches roaming security keys. {@link #combinedAssertion} asserts against the first connected key,
 * {@link #authenticators} enumerates them, and {@link #authenticatorAssertion} targets a specific one; all three
 * speak CTAP2 to the device, handing {@code libfido2} the SHA-256 of {@code clientDataJSON} (the library signs
 * over the hash directly) and reading the raw authenticator data, signature, credential id, user handle, and
 * optional hmac-secret output back out. The nearby-device transport is left to the base class.
 *
 * @implNote The user gesture (touch, PIN, biometric) is enforced by the authenticator itself; this backend
 * passes no PIN and lets the device prompt. With no device connected the assertion fails cleanly with a
 * {@link PasskeyException} rather than blocking. Requires {@code libfido2} 1.7+ for the raw authenticator-data
 * accessors.
 */
public final class LinuxAuthenticator extends BaseAuthenticator {
    private static final System.Logger LOG = Log.get(LinuxAuthenticator.class);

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
    public LinuxAuthenticator() throws PasskeyException {
        try {
            LOG.log(Level.TRACE, "fido_init(0)");
            Fido2.fido_init(0);
        } catch (Throwable throwable) {
            LOG.log(Level.ERROR, "libfido2 initialisation failed", throwable);
            throw new PasskeyUnavailableException("libfido2 is unavailable", throwable);
        }
    }

    @Override
    protected PasskeyAssertion combinedAssertion(PasskeyRequest request, byte[] clientDataJson) throws PasskeyException {
        // Linux has no system picker to choose across the connected keys, and silently asserting against an
        // arbitrary one would be a footgun. Make the caller pick: enumerate with getAuthenticators() and target a
        // specific key with getAssertion(request, authenticator).
        LOG.log(Level.WARNING, "Combined assertion is unavailable on Linux; enumerate with getAuthenticators() "
                + "and target a key with getAssertion(request, authenticator)");
        throw new PasskeyUnavailableException("Linux has no combined passkey picker; enumerate the connected keys "
                + "with getAuthenticators() and target one with getAssertion(request, authenticator)");
    }

    @Override
    protected PasskeyAssertion authenticatorAssertion(PasskeyRequest request, byte[] clientDataJson, Authenticator authenticator)
            throws PasskeyException {
        LOG.log(Level.INFO, () -> "Assertion requested for rpId " + request.relyingPartyId()
                + " against authenticator " + authenticator.handle());
        try (var arena = Arena.ofConfined()) {
            return assertAgainst(arena, request, clientDataJson, authenticator.handle());
        }
    }

    @Override
    protected HybridBleScanner hybridBleScanner() {
        // BlueZ over D-Bus watches for the phone's caBLE advertisement; no elevated privileges needed.
        return new LinuxBleScanner();
    }

    @Override
    protected List<Authenticator> authenticators() throws PasskeyException {
        try (var arena = Arena.ofConfined()) {
            LOG.log(Level.TRACE, () -> "fido_dev_info_new(" + MAX_DEVICES + ")");
            var devList = Fido2.fido_dev_info_new(MAX_DEVICES);
            if (devList.address() == 0) {
                LOG.log(Level.ERROR, "fido_dev_info_new returned null");
                throw new PasskeyFailedException("fido_dev_info_new failed");
            }
            try {
                var found = arena.allocate(ValueLayout.JAVA_LONG);
                check(Fido2.fido_dev_info_manifest(devList, MAX_DEVICES, found), "fido_dev_info_manifest");
                var count = found.get(ValueLayout.JAVA_LONG, 0);
                LOG.log(Level.DEBUG, () -> "fido_dev_info_manifest enumerated " + count + " authenticator(s)");
                var keys = new ArrayList<Authenticator>();
                for (var i = 0L; i < count; i++) {
                    var info = Fido2.fido_dev_info_ptr(devList, i);
                    if (info.address() == 0) {
                        continue;
                    }
                    var path = cString(Fido2.fido_dev_info_path(info));
                    if (path == null) {
                        continue;
                    }
                    var product = cString(Fido2.fido_dev_info_product(info));
                    LOG.log(Level.TRACE, () -> "enumerated authenticator product=" + product + " path=" + path);
                    keys.add(new Authenticator(product == null || product.isBlank() ? "FIDO2 authenticator" : product, path));
                }
                return List.copyOf(keys);
            } finally {
                Fido2.fido_dev_info_free(addressCell(arena, devList), MAX_DEVICES);
            }
        }
    }

    /**
     * Allocates the {@code libfido2} handles, runs the ceremony against {@code devicePath}, and frees them.
     */
    private PasskeyAssertion assertAgainst(Arena arena, PasskeyRequest request, byte[] clientDataJson,
                                           String devicePath) throws PasskeyException {
        LOG.log(Level.TRACE, "fido_assert_new()");
        var assertHandle = Fido2.fido_assert_new();
        if (assertHandle.address() == 0) {
            LOG.log(Level.ERROR, "fido_assert_new returned null");
            throw new PasskeyFailedException("fido_assert_new failed");
        }
        LOG.log(Level.TRACE, "fido_dev_new()");
        var devHandle = Fido2.fido_dev_new();
        if (devHandle.address() == 0) {
            LOG.log(Level.ERROR, "fido_dev_new returned null");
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
        var allowList = request.allowedCredentialIds();
        for (var id : allowList) {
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
        LOG.log(Level.DEBUG, () -> "opened FIDO device " + devicePath);
        int status;
        try {
            LOG.log(Level.TRACE, "fido_dev_get_assert()");
            status = Fido2.fido_dev_get_assert(devHandle, assertHandle, MemorySegment.NULL);
        } finally {
            LOG.log(Level.TRACE, "fido_dev_close()");
            Fido2.fido_dev_close(devHandle);
        }
        LOG.log(Level.TRACE, () -> "fido_dev_get_assert -> " + strerror(status));
        if (status != Fido2.FIDO_OK()) {
            var failure = assertionError(status);
            LOG.log(Level.ERROR, () -> "fido_dev_get_assert failed: " + strerror(status), failure);
            throw failure;
        }
        LOG.log(Level.DEBUG, () -> "fido_assert_count = " + Fido2.fido_assert_count(assertHandle));
        if (Fido2.fido_assert_count(assertHandle) <= 0) {
            LOG.log(Level.DEBUG, "authenticator returned no assertions");
            throw new PasskeyNoCredentialException("the authenticator returned no assertions");
        }
        var authenticatorData = read(Fido2.fido_assert_authdata_raw_ptr(assertHandle, 0),
                Fido2.fido_assert_authdata_raw_len(assertHandle, 0));
        var signature = read(Fido2.fido_assert_sig_ptr(assertHandle, 0), Fido2.fido_assert_sig_len(assertHandle, 0));
        var credentialId = read(Fido2.fido_assert_id_ptr(assertHandle, 0), Fido2.fido_assert_id_len(assertHandle, 0));
        var userHandle = read(Fido2.fido_assert_user_id_ptr(assertHandle, 0), Fido2.fido_assert_user_id_len(assertHandle, 0));
        var prfOutput = prfEvalFirst == null ? null
                : read(Fido2.fido_assert_hmac_secret_ptr(assertHandle, 0), Fido2.fido_assert_hmac_secret_len(assertHandle, 0));

        if (credentialId == null && allowList.length > 0) {
            credentialId = allowList[0];
        }
        if (credentialId == null) {
            LOG.log(Level.ERROR, "authenticator returned no credential id");
            throw new PasskeyFailedException("authenticator returned no credential id");
        }
        if (authenticatorData == null || signature == null) {
            LOG.log(Level.ERROR, "authenticator returned an incomplete assertion");
            throw new PasskeyFailedException("authenticator returned an incomplete assertion");
        }
        LOG.log(Level.INFO, "Assertion completed (credentialIdLength=" + credentialId.length + ")");
        return new PasskeyAssertion(credentialId, authenticatorData, clientDataJson, signature,
                userHandle, prfOutput);
    }

    /**
     * Maps a failed {@code fido_dev_get_assert} status to the matching exception. The status values come from
     * {@link Fido2} as accessor methods, so this is an {@code if} chain rather than a {@code switch}.
     */
    static PasskeyException assertionError(int status) {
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
     * Maps Warden's user-verification preference onto a {@code fido_opt_t}.
     */
    static int userVerification(UserVerification userVerification) {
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
    static byte[] prfSalt(byte[] prfEvalFirst) {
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
        LOG.log(Level.TRACE, () -> call + " -> " + strerror(status));
        if (status != Fido2.FIDO_OK()) {
            var failure = new PasskeyFailedException(call + " failed: " + strerror(status));
            LOG.log(Level.ERROR, () -> call + " failed: " + strerror(status), failure);
            throw failure;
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
     * Reads a native UTF-8 C string, returning {@code null} for a null pointer.
     */
    private static String cString(MemorySegment pointer) {
        if (pointer.address() == 0) {
            return null;
        }
        return pointer.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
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
    private static void free(Arena arena, Consumer<MemorySegment> freeFunction, MemorySegment handle) {
        freeFunction.accept(addressCell(arena, handle));
    }
}
