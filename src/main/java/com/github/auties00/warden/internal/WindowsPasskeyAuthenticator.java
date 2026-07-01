package com.github.auties00.warden.internal;

import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.PasskeyConstraintException;
import com.github.auties00.warden.PasskeyException;
import com.github.auties00.warden.PasskeyFailedException;
import com.github.auties00.warden.PasskeyNotAllowedException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.PasskeyUnavailableException;
import com.github.auties00.warden.UserVerification;
import com.github.auties00.warden.internal.bindings.windows.WebAuthn;
import com.github.auties00.warden.internal.bindings.windows._WEBAUTHN_ASSERTION;
import com.github.auties00.warden.internal.bindings.windows._WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS;
import com.github.auties00.warden.internal.bindings.windows._WEBAUTHN_CLIENT_DATA;
import com.github.auties00.warden.internal.bindings.windows._WEBAUTHN_CREDENTIAL;
import com.github.auties00.warden.internal.bindings.windows._WEBAUTHN_CREDENTIALS;
import com.github.auties00.warden.internal.bindings.windows._WEBAUTHN_HMAC_SECRET_SALT;
import com.github.auties00.warden.internal.bindings.windows._WEBAUTHN_HMAC_SECRET_SALT_VALUES;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;

/**
 * Windows passkey backend, driving Windows Hello through the WebAuthn API in {@code webauthn.dll} via the
 * jextract-generated {@link WebAuthn} binding.
 *
 * <p>{@link #assertWith} marshals the request into a {@code WEBAUTHN_CLIENT_DATA} and a
 * {@code WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS}, calls {@code WebAuthNAuthenticatorGetAssertion} (which
 * surfaces the Windows Hello prompt and resolves the credential, whether platform-stored, phone-synced, or
 * reached over hybrid), and maps the returned {@code WEBAUTHN_ASSERTION} into a {@link PasskeyAssertion}.
 *
 * @implNote The downcall handles are resolved eagerly in the constructor so an unavailable API (a Windows
 * build without {@code webauthn.dll}, before Windows 10 1903) surfaces immediately to {@link Authenticators}
 * rather than failing later. The hash of {@code clientDataJSON} is computed inside {@code webauthn.dll}, so the
 * backend passes the raw JSON and the {@code SHA-256} algorithm id. The PRF (hmac-secret) extension is wired
 * through {@code pHmacSecretSaltValues}/{@code pHmacSecret} and requires a Windows build new enough to support
 * assertion-options version 5.
 */
final class WindowsPasskeyAuthenticator extends BasePasskeyAuthenticator {
    private static final int S_OK = 0;

    /**
     * The WebAuthn error name {@code webauthn.dll} reports for user cancellation, timeout, a missing
     * credential, or a missing device, all surfaced as {@link PasskeyNotAllowedException}.
     */
    private static final String NOT_ALLOWED_ERROR = "NotAllowedError";

    /**
     * The WebAuthn error name {@code webauthn.dll} reports when a constraint, typically the requested user
     * verification, could not be satisfied.
     */
    private static final String CONSTRAINT_ERROR = "ConstraintError";

    /**
     * The fixed label the WebAuthn PRF extension prepends to the evaluation input before hashing it into the
     * hmac-secret salt.
     */
    private static final byte[] PRF_LABEL = "WebAuthn PRF".getBytes(StandardCharsets.UTF_8);

    /**
     * Lazily-resolved {@code user32} window lookups, used only to resolve the {@link WardenAuthenticator#NO_WINDOW}
     * default parent window.
     */
    private static volatile boolean user32Resolved;
    private static volatile MethodHandle getForegroundWindow;
    private static volatile MethodHandle getTopWindow;

    /**
     * Constructs the backend, loading {@code webauthn.dll} and resolving the assertion downcall.
     *
     * @throws PasskeyException if {@code webauthn.dll} or the assertion entry point cannot be resolved
     */
    WindowsPasskeyAuthenticator() throws PasskeyException {
        super(Platform.WINDOWS);
        try {
            System.loadLibrary("webauthn");
            WebAuthn.WebAuthNAuthenticatorGetAssertion$handle();
            WebAuthn.WebAuthNFreeAssertion$handle();
        } catch (Throwable throwable) {
            throw new PasskeyUnavailableException("The Windows WebAuthn API is unavailable", throwable);
        }
    }

    @Override
    PasskeyAssertion assertWith(PasskeyRequest request, byte[] clientDataJson, long nativeWindowHandle)
            throws PasskeyException {
        try (var arena = Arena.ofConfined()) {
            var rpId = arena.allocateFrom(request.relyingPartyId(), StandardCharsets.UTF_16LE);
            var clientData = buildClientData(arena, clientDataJson);
            var prfEvalFirst = request.prfEvalFirst();
            var options = buildOptions(arena, request, prfEvalFirst);

            var hWnd = nativeWindowHandle == NO_WINDOW
                    ? defaultParentWindow()
                    : MemorySegment.ofAddress(nativeWindowHandle);
            var ppAssertion = arena.allocate(ValueLayout.ADDRESS);
            var hr = WebAuthn.WebAuthNAuthenticatorGetAssertion(hWnd, rpId, clientData, options, ppAssertion);
            if (hr != S_OK) {
                throw assertionError(hr, hWnd);
            }

            var pAssertion = ppAssertion.get(ValueLayout.ADDRESS, 0);
            if (pAssertion.address() == 0) {
                throw new PasskeyFailedException("WebAuthNAuthenticatorGetAssertion returned no assertion");
            }
            try {
                var assertion = pAssertion.reinterpret(_WEBAUTHN_ASSERTION.layout().byteSize());
                return mapAssertion(assertion, clientDataJson, prfEvalFirst != null);
            } finally {
                WebAuthn.WebAuthNFreeAssertion(pAssertion);
            }
        }
    }

    /**
     * Maps a failed {@code WebAuthNAuthenticatorGetAssertion} HRESULT to the matching exception, using the
     * error-name bucketing {@code webauthn.dll} exposes.
     */
    private static PasskeyException assertionError(int hr, MemorySegment hWnd) {
        var name = errorName(hr);
        var detail = name + " (0x" + Integer.toHexString(hr) + ")";
        if (NOT_ALLOWED_ERROR.equals(name)) {
            return new PasskeyNotAllowedException("Windows passkey ceremony was not allowed: " + detail);
        }
        if (CONSTRAINT_ERROR.equals(name)) {
            return new PasskeyConstraintException("Windows could not satisfy the requested user verification: "
                    + detail);
        }
        var message = "WebAuthNAuthenticatorGetAssertion failed: " + detail;
        if (hr == WebAuthn.NTE_INVALID_PARAMETER() && hWnd.address() == 0) {
            message += "; Windows could not resolve a parent window: pass your application window's HWND to "
                    + "getAssertion(request, hwnd)";
        }
        return new PasskeyFailedException(message);
    }

    /**
     * Builds the {@code WEBAUTHN_CLIENT_DATA} carrying the JSON and the SHA-256 algorithm id.
     */
    private MemorySegment buildClientData(Arena arena, byte[] clientDataJson) {
        var clientData = _WEBAUTHN_CLIENT_DATA.allocate(arena);
        _WEBAUTHN_CLIENT_DATA.dwVersion(clientData, WebAuthn.WEBAUTHN_CLIENT_DATA_CURRENT_VERSION());
        _WEBAUTHN_CLIENT_DATA.cbClientDataJSON(clientData, clientDataJson.length);
        _WEBAUTHN_CLIENT_DATA.pbClientDataJSON(clientData, bytes(arena, clientDataJson));
        // jextract truncates the wide-string macro, so allocate L"SHA-256" here.
        _WEBAUTHN_CLIENT_DATA.pwszHashAlgId(clientData, arena.allocateFrom("SHA-256", StandardCharsets.UTF_16LE));
        return clientData;
    }

    /**
     * Builds the {@code WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS}, wiring the timeout, user verification,
     * allow list, and PRF salt.
     */
    private MemorySegment buildOptions(Arena arena, PasskeyRequest request, byte[] prfEvalFirst) {
        var options = _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.allocate(arena);
        var version = prfEvalFirst != null
                ? WebAuthn.WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION()
                : WebAuthn.WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4();
        _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.dwVersion(options, version);
        _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.dwTimeoutMilliseconds(options, timeoutMillis(request));
        _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.dwUserVerificationRequirement(
                options, userVerification(request.userVerification()));

        var allowList = request.allowedCredentialIds();
        if (allowList.length > 0) {
            var credentials = arena.allocate(_WEBAUTHN_CREDENTIAL.layout(), allowList.length);
            var type = arena.allocateFrom("public-key", StandardCharsets.UTF_16LE);
            for (var i = 0; i < allowList.length; i++) {
                var credential = _WEBAUTHN_CREDENTIAL.asSlice(credentials, i);
                var id = allowList[i];
                _WEBAUTHN_CREDENTIAL.dwVersion(credential, WebAuthn.WEBAUTHN_CREDENTIAL_CURRENT_VERSION());
                _WEBAUTHN_CREDENTIAL.cbId(credential, id.length);
                _WEBAUTHN_CREDENTIAL.pbId(credential, bytes(arena, id));
                _WEBAUTHN_CREDENTIAL.pwszCredentialType(credential, type);
            }
            var credentialList = _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.CredentialList(options);
            _WEBAUTHN_CREDENTIALS.cCredentials(credentialList, allowList.length);
            _WEBAUTHN_CREDENTIALS.pCredentials(credentialList, credentials);
        }

        if (prfEvalFirst != null) {
            var salt = prfSalt(prfEvalFirst);
            var saltValue = _WEBAUTHN_HMAC_SECRET_SALT.allocate(arena);
            _WEBAUTHN_HMAC_SECRET_SALT.cbFirst(saltValue, salt.length);
            _WEBAUTHN_HMAC_SECRET_SALT.pbFirst(saltValue, bytes(arena, salt));
            var saltValues = _WEBAUTHN_HMAC_SECRET_SALT_VALUES.allocate(arena);
            _WEBAUTHN_HMAC_SECRET_SALT_VALUES.pGlobalHmacSalt(saltValues, saltValue);
            _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.pHmacSecretSaltValues(options, saltValues);
        }
        return options;
    }

    /**
     * Reads the fields of the returned {@code WEBAUTHN_ASSERTION} into a {@link PasskeyAssertion}.
     */
    private PasskeyAssertion mapAssertion(MemorySegment assertion, byte[] clientDataJson, boolean prfRequested) {
        var authenticatorData = read(_WEBAUTHN_ASSERTION.pbAuthenticatorData(assertion),
                _WEBAUTHN_ASSERTION.cbAuthenticatorData(assertion));
        var signature = read(_WEBAUTHN_ASSERTION.pbSignature(assertion),
                _WEBAUTHN_ASSERTION.cbSignature(assertion));
        var credential = _WEBAUTHN_ASSERTION.Credential(assertion);
        var credentialId = read(_WEBAUTHN_CREDENTIAL.pbId(credential), _WEBAUTHN_CREDENTIAL.cbId(credential));
        var userHandle = read(_WEBAUTHN_ASSERTION.pbUserId(assertion), _WEBAUTHN_ASSERTION.cbUserId(assertion));

        byte[] prfOutput = null;
        if (prfRequested && _WEBAUTHN_ASSERTION.dwVersion(assertion) >= 3) {
            var pHmacSecret = _WEBAUTHN_ASSERTION.pHmacSecret(assertion);
            if (pHmacSecret.address() != 0) {
                var hmacSecret = pHmacSecret.reinterpret(_WEBAUTHN_HMAC_SECRET_SALT.layout().byteSize());
                prfOutput = read(_WEBAUTHN_HMAC_SECRET_SALT.pbFirst(hmacSecret),
                        _WEBAUTHN_HMAC_SECRET_SALT.cbFirst(hmacSecret));
            }
        }
        return new PasskeyAssertion(credentialId, authenticatorData, clientDataJson, signature,
                userHandle == null || userHandle.length == 0 ? null : userHandle, prfOutput);
    }

    /**
     * Maps Warden's user-verification preference onto the WebAuthn requirement constant.
     */
    private static int userVerification(UserVerification userVerification) {
        return switch (userVerification) {
            case REQUIRED -> WebAuthn.WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED();
            case PREFERRED -> WebAuthn.WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED();
            case DISCOURAGED -> WebAuthn.WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED();
        };
    }

    /**
     * Returns the ceremony timeout in milliseconds, clamped to a positive {@code int}.
     */
    private static int timeoutMillis(PasskeyRequest request) {
        var millis = request.timeout().toMillis();
        return millis > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) millis;
    }

    /**
     * Maps the WebAuthn PRF evaluation input to the 32-byte hmac-secret salt the authenticator hashes under
     * the credential secret: {@code SHA-256("WebAuthn PRF" || 0x00 || input)}.
     */
    private static byte[] prfSalt(byte[] prfEvalFirst) {
        var salted = new byte[PRF_LABEL.length + 1 + prfEvalFirst.length];
        System.arraycopy(PRF_LABEL, 0, salted, 0, PRF_LABEL.length);
        salted[PRF_LABEL.length] = 0x00;
        System.arraycopy(prfEvalFirst, 0, salted, PRF_LABEL.length + 1, prfEvalFirst.length);
        return ClientData.sha256(salted);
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
    private static byte[] read(MemorySegment pointer, int length) {
        if (pointer.address() == 0 || length <= 0) {
            return null;
        }
        return pointer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
    }

    /**
     * Returns the human-readable WebAuthn error name for the given {@code HRESULT}.
     */
    private static String errorName(int hr) {
        try {
            var name = WebAuthn.WebAuthNGetErrorName(hr);
            if (name.address() == 0) {
                return "UnknownError";
            }
            return name.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_16LE);
        } catch (Throwable throwable) {
            return "UnknownError";
        }
    }

    /**
     * Resolves the parent window for a {@link WardenAuthenticator#NO_WINDOW} request: the foreground window,
     * falling back to the top-level window, the same choice {@code libfido2}'s {@code winhello.c} makes for a
     * windowless caller. Returns {@code MemorySegment.NULL} only if neither can be resolved.
     */
    private static MemorySegment defaultParentWindow() {
        ensureUser32();
        try {
            if (getForegroundWindow != null) {
                var foreground = (MemorySegment) getForegroundWindow.invokeExact();
                if (foreground.address() != 0) {
                    return foreground;
                }
            }
            if (getTopWindow != null) {
                var top = (MemorySegment) getTopWindow.invokeExact(MemorySegment.NULL);
                if (top.address() != 0) {
                    return top;
                }
            }
        } catch (Throwable ignored) {
            // fall through to NULL
        }
        return MemorySegment.NULL;
    }

    /**
     * Lazily resolves {@code GetForegroundWindow} and {@code GetTopWindow} from user32, caching the result.
     */
    private static synchronized void ensureUser32() {
        if (user32Resolved) {
            return;
        }
        try {
            var user32 = SymbolLookup.libraryLookup("User32", Arena.global());
            var linker = Linker.nativeLinker();
            getForegroundWindow = linker.downcallHandle(user32.findOrThrow("GetForegroundWindow"),
                    FunctionDescriptor.of(ValueLayout.ADDRESS));
            getTopWindow = linker.downcallHandle(user32.findOrThrow("GetTopWindow"),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        } catch (Throwable ignored) {
            // user32 unavailable; defaultParentWindow falls back to NULL
        }
        user32Resolved = true;
    }
}
