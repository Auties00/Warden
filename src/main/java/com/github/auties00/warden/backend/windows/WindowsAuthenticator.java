package com.github.auties00.warden.backend.windows;
import com.github.auties00.warden.backend.AuthenticatorBackends;
import com.github.auties00.warden.backend.BaseAuthenticator;
import com.github.auties00.warden.hybrid.HybridBleScanner;
import com.github.auties00.warden.util.Log;
import com.github.auties00.warden.webauthn.ClientData;

import com.github.auties00.warden.Authenticator;
import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.exception.PasskeyConstraintException;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNotAllowedException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyUnavailableException;
import com.github.auties00.warden.UserVerification;
import com.github.auties00.warden.backend.windows.bindings.WebAuthn;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_ASSERTION;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_AUTHENTICATOR_DETAILS;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_AUTHENTICATOR_DETAILS_LIST;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_CLIENT_DATA;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_CREDENTIAL;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_CREDENTIALS;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_HMAC_SECRET_SALT;
import com.github.auties00.warden.backend.windows.bindings._WEBAUTHN_HMAC_SECRET_SALT_VALUES;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Windows passkey backend, driving the WebAuthn API in {@code webauthn.dll} via the jextract-generated
 * {@link WebAuthn} binding.
 *
 * <p>{@link #combinedAssertion} marshals the request into a {@code WEBAUTHN_CLIENT_DATA} and a
 * {@code WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS} with no {@code dwAuthenticatorAttachment} restriction,
 * calls {@code WebAuthNAuthenticatorGetAssertion} (which surfaces Windows' combined prompt across Windows Hello,
 * a security key, and a nearby phone), and maps the returned {@code WEBAUTHN_ASSERTION} into a
 * {@link PasskeyAssertion}. On Windows 11 24H2+ (WebAuthn API v9) {@link #authenticators()} enumerates each
 * authenticator through {@code WebAuthNGetAuthenticatorList} and {@link #authenticatorAssertion} targets one by
 * its {@code pbAuthenticatorId}; older builds expose only the synthetic OS-prompt entry. The nearby-device
 * (hybrid) transport is Warden's own and is left to the base class.
 *
 * @implNote The downcall handles are resolved eagerly in the constructor so an unavailable API (a Windows
 * build without {@code webauthn.dll}, before Windows 10 1903) surfaces immediately to {@link AuthenticatorBackends}
 * rather than failing later. The hash of {@code clientDataJSON} is computed inside {@code webauthn.dll}, so the
 * backend passes the raw JSON and the {@code SHA-256} algorithm id. The PRF (hmac-secret) extension is wired
 * through {@code pHmacSecretSaltValues}/{@code pHmacSecret} and requires a Windows build new enough to support
 * assertion-options version 5.
 */
public final class WindowsAuthenticator extends BaseAuthenticator {
    private static final System.Logger LOG = Log.get(WindowsAuthenticator.class);
    private static final int S_OK = 0;

    /**
     * The opaque {@link Authenticator#handle()} of the synthetic entry standing for the Windows OS prompt.
     * Targeting it runs the combined ceremony, the same as {@link #getAssertion(PasskeyRequest)}.
     */
    private static final String HANDLE_OS_PROMPT = "windows-os-prompt";

    /**
     * Prefix marking an {@link Authenticator#handle()} that names a specific authenticator enumerated through
     * {@code WebAuthNGetAuthenticatorList}. The rest of the handle is the {@code pbAuthenticatorId} bytes,
     * base64url-encoded, which {@link #authenticatorAssertion} decodes and pins on the assertion options.
     */
    private static final String HANDLE_AUTHENTICATOR_PREFIX = "winauth:";

    /**
     * The WebAuthn API version that introduced {@code WebAuthNGetAuthenticatorList} and per-authenticator
     * targeting through {@code pbAuthenticatorId} (Windows 11 24H2).
     */
    private static final int WEBAUTHN_API_VERSION_9 = 9;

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
     * Lazily-resolved {@code user32} window lookups, used to resolve the default parent window to anchor the
     * prompt to.
     */
    private static volatile boolean user32Resolved;
    private static volatile MethodHandle getForegroundWindow;
    private static volatile MethodHandle getTopWindow;

    /**
     * Constructs the backend, loading {@code webauthn.dll} and resolving the assertion downcall.
     *
     * @throws PasskeyException if {@code webauthn.dll} or the assertion entry point cannot be resolved
     */
    public WindowsAuthenticator() throws PasskeyException {
        try {
            LOG.log(Level.TRACE, "loading webauthn.dll and resolving the assertion downcall handles");
            System.loadLibrary("webauthn");
            WebAuthn.WebAuthNAuthenticatorGetAssertion$handle();
            WebAuthn.WebAuthNFreeAssertion$handle();
            LOG.log(Level.DEBUG, "Windows WebAuthn backend initialised");
        } catch (Throwable throwable) {
            LOG.log(Level.ERROR, "The Windows WebAuthn API is unavailable", throwable);
            throw new PasskeyUnavailableException("The Windows WebAuthn API is unavailable", throwable);
        }
    }

    @Override
    protected PasskeyAssertion combinedAssertion(PasskeyRequest request, byte[] clientDataJson) throws PasskeyException {
        return assertion(request, clientDataJson, null);
    }

    @Override
    protected HybridBleScanner hybridBleScanner() {
        // WinRT's BluetoothLEAdvertisementWatcher watches for the phone's caBLE advertisement.
        return new WindowsBleScanner();
    }

    @Override
    protected List<Authenticator> authenticators() {
        var result = new ArrayList<Authenticator>();
        result.add(new Authenticator("Windows security prompt", HANDLE_OS_PROMPT));
        // Windows 11 24H2+ (WebAuthn API v9) can enumerate each authenticator (Windows Hello, a plugged-in
        // security key, a registered plugin); older builds have no such API, so only the synthetic prompt entry
        // is offered. Targeting the prompt entry always runs the combined picker.
        if (apiVersion() >= WEBAUTHN_API_VERSION_9) {
            LOG.log(Level.DEBUG, "WebAuthn API v9 available; enumerating individual authenticators");
            result.addAll(enumerateAuthenticators());
        } else {
            LOG.log(Level.DEBUG, "WebAuthn API below v9; offering only the OS prompt entry");
        }
        LOG.log(Level.DEBUG, () -> "offering " + result.size() + " Windows authenticator(s)");
        return List.copyOf(result);
    }

    @Override
    protected PasskeyAssertion authenticatorAssertion(PasskeyRequest request, byte[] clientDataJson, Authenticator authenticator)
            throws PasskeyException {
        var handle = authenticator.handle();
        LOG.log(Level.DEBUG, () -> "assertion targeting authenticator handle=" + handle);
        if (HANDLE_OS_PROMPT.equals(handle)) {
            return combinedAssertion(request, clientDataJson);
        }
        if (handle.startsWith(HANDLE_AUTHENTICATOR_PREFIX)) {
            if (apiVersion() < WEBAUTHN_API_VERSION_9) {
                var unavailable = new PasskeyUnavailableException("targeting a specific Windows authenticator requires "
                        + "Windows 11 24H2 (WebAuthn API v9)");
                LOG.log(Level.ERROR, "cannot target a specific authenticator on this Windows build", unavailable);
                throw unavailable;
            }
            return assertion(request, clientDataJson, decodeAuthenticatorId(handle));
        }
        var unknown = new PasskeyUnavailableException("unknown Windows authenticator handle: " + handle);
        LOG.log(Level.ERROR, "unknown Windows authenticator handle", unknown);
        throw unknown;
    }

    /**
     * Runs {@code WebAuthNAuthenticatorGetAssertion}, optionally pinned to a specific authenticator by its
     * {@code pbAuthenticatorId}; a {@code null} id leaves Windows to show its combined picker.
     */
    private PasskeyAssertion assertion(PasskeyRequest request, byte[] clientDataJson, byte[] authenticatorId)
            throws PasskeyException {
        LOG.log(Level.DEBUG, () -> "running WebAuthn assertion for rpId=" + request.relyingPartyId()
                + (authenticatorId == null ? " (combined OS picker)" : " (targeted authenticator)"));
        try (var arena = Arena.ofConfined()) {
            var rpId = arena.allocateFrom(request.relyingPartyId(), StandardCharsets.UTF_16LE);
            var clientData = buildClientData(arena, clientDataJson);
            var prfEvalFirst = request.prfEvalFirst();
            var options = buildOptions(arena, request, prfEvalFirst);
            if (authenticatorId != null) {
                LOG.log(Level.TRACE, () -> "pinning assertion options to authenticator id (" + authenticatorId.length + " bytes)");
                _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.dwVersion(options,
                        WebAuthn.WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION());
                _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.cbAuthenticatorId(options, authenticatorId.length);
                _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS.pbAuthenticatorId(options, bytes(arena, authenticatorId));
            }

            var hWnd = defaultParentWindow();
            var ppAssertion = arena.allocate(ValueLayout.ADDRESS);
            LOG.log(Level.TRACE, () -> "WebAuthNAuthenticatorGetAssertion(hWnd=0x" + Long.toHexString(hWnd.address()) + ")");
            var hr = WebAuthn.WebAuthNAuthenticatorGetAssertion(hWnd, rpId, clientData, options, ppAssertion);
            LOG.log(Level.TRACE, () -> "WebAuthNAuthenticatorGetAssertion returned 0x" + Integer.toHexString(hr));
            if (hr != S_OK) {
                var error = assertionError(hr, hWnd);
                LOG.log(Level.DEBUG, () -> "assertion failed: " + errorName(hr) + " (0x" + Integer.toHexString(hr) + ")");
                LOG.log(Level.ERROR, "WebAuthNAuthenticatorGetAssertion failed", error);
                throw error;
            }

            var pAssertion = ppAssertion.get(ValueLayout.ADDRESS, 0);
            if (pAssertion.address() == 0) {
                var failure = new PasskeyFailedException("WebAuthNAuthenticatorGetAssertion returned no assertion");
                LOG.log(Level.ERROR, "WebAuthNAuthenticatorGetAssertion returned no assertion", failure);
                throw failure;
            }
            try {
                var assertion = pAssertion.reinterpret(_WEBAUTHN_ASSERTION.layout().byteSize());
                var result = mapAssertion(assertion, clientDataJson, prfEvalFirst != null);
                LOG.log(Level.DEBUG, "Windows assertion completed successfully");
                return result;
            } finally {
                LOG.log(Level.TRACE, "WebAuthNFreeAssertion");
                WebAuthn.WebAuthNFreeAssertion(pAssertion);
            }
        }
    }

    /**
     * Enumerates the authenticators Windows can surface through {@code WebAuthNGetAuthenticatorList}, each keyed
     * by its {@code pbAuthenticatorId}. Best-effort: any failure (including {@code NTE_NOT_FOUND}) yields an
     * empty list, leaving only the synthetic prompt entry.
     */
    private static List<Authenticator> enumerateAuthenticators() {
        try (var arena = Arena.ofConfined()) {
            var ppList = arena.allocate(ValueLayout.ADDRESS);
            LOG.log(Level.TRACE, "WebAuthNGetAuthenticatorList");
            var listHr = WebAuthn.WebAuthNGetAuthenticatorList(MemorySegment.NULL, ppList);
            if (listHr != S_OK) {
                LOG.log(Level.DEBUG, () -> "WebAuthNGetAuthenticatorList returned 0x" + Integer.toHexString(listHr)
                        + "; no enumerable authenticators");
                return List.of();
            }
            var pList = ppList.get(ValueLayout.ADDRESS, 0);
            if (pList.address() == 0) {
                return List.of();
            }
            try {
                var list = pList.reinterpret(_WEBAUTHN_AUTHENTICATOR_DETAILS_LIST.layout().byteSize());
                var count = _WEBAUTHN_AUTHENTICATOR_DETAILS_LIST.cAuthenticatorDetails(list);
                var ppDetails = _WEBAUTHN_AUTHENTICATOR_DETAILS_LIST.ppAuthenticatorDetails(list);
                if (count <= 0 || ppDetails.address() == 0) {
                    return List.of();
                }
                LOG.log(Level.DEBUG, () -> "WebAuthNGetAuthenticatorList reported " + count + " authenticator(s)");
                var details = ppDetails.reinterpret((long) count * ValueLayout.ADDRESS.byteSize());
                var authenticators = new ArrayList<Authenticator>();
                for (var i = 0; i < count; i++) {
                    var pDetail = details.getAtIndex(ValueLayout.ADDRESS, i);
                    if (pDetail.address() == 0) {
                        continue;
                    }
                    var detail = pDetail.reinterpret(_WEBAUTHN_AUTHENTICATOR_DETAILS.layout().byteSize());
                    var id = read(_WEBAUTHN_AUTHENTICATOR_DETAILS.pbAuthenticatorId(detail),
                            _WEBAUTHN_AUTHENTICATOR_DETAILS.cbAuthenticatorId(detail));
                    if (id == null) {
                        continue;
                    }
                    var name = wideString(_WEBAUTHN_AUTHENTICATOR_DETAILS.pwszAuthenticatorName(detail));
                    LOG.log(Level.TRACE, () -> "enumerated authenticator '"
                            + (name == null || name.isBlank() ? "Windows authenticator" : name)
                            + "' with id (" + id.length + " bytes)");
                    authenticators.add(new Authenticator(
                            name == null || name.isBlank() ? "Windows authenticator" : name,
                            HANDLE_AUTHENTICATOR_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(id)));
                }
                LOG.log(Level.DEBUG, () -> "enumerated " + authenticators.size() + " targetable Windows authenticator(s)");
                return List.copyOf(authenticators);
            } finally {
                LOG.log(Level.TRACE, "WebAuthNFreeAuthenticatorList");
                WebAuthn.WebAuthNFreeAuthenticatorList(pList);
            }
        } catch (Throwable throwable) {
            LOG.log(Level.DEBUG, "authenticator enumeration failed; falling back to the OS prompt only", throwable);
            return List.of();
        }
    }

    /**
     * Returns the WebAuthn API version {@code webauthn.dll} reports, or {@code 0} if it cannot be queried.
     */
    private static int apiVersion() {
        try {
            var version = WebAuthn.WebAuthNGetApiVersionNumber.makeInvoker().apply();
            LOG.log(Level.DEBUG, () -> "WebAuthn API version = " + version);
            return version;
        } catch (Throwable throwable) {
            LOG.log(Level.TRACE, "WebAuthNGetApiVersionNumber unavailable; assuming API version 0", throwable);
            return 0;
        }
    }

    /**
     * Decodes the base64url {@code pbAuthenticatorId} out of a {@code winauth:<id>} handle.
     */
    private static byte[] decodeAuthenticatorId(String handle) throws PasskeyException {
        try {
            return Base64.getUrlDecoder().decode(handle.substring(HANDLE_AUTHENTICATOR_PREFIX.length()));
        } catch (IllegalArgumentException exception) {
            throw new PasskeyFailedException("invalid Windows authenticator handle: " + handle);
        }
    }

    /**
     * Reads a null-terminated UTF-16LE string from a native pointer, or {@code null} when the pointer is null.
     */
    private static String wideString(MemorySegment pointer) {
        if (pointer.address() == 0) {
            return null;
        }
        return pointer.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_16LE);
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
            message += "; Windows could not resolve a parent window (no foreground or top-level window is "
                    + "available to anchor the prompt)";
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
     * allow list, and PRF salt. {@code dwAuthenticatorAttachment} is left unset (any authenticator), so Windows
     * shows its combined picker.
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
        LOG.log(Level.TRACE, () -> "mapped WEBAUTHN_ASSERTION: credential-id "
                + (credentialId == null ? 0 : credentialId.length) + " bytes, authenticatorData "
                + (authenticatorData == null ? 0 : authenticatorData.length) + " bytes, prfRequested=" + prfRequested);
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
     * Resolves a parent window to anchor the prompt to: the foreground window, falling back to the top-level
     * window, the same choice {@code libfido2}'s {@code winhello.c} makes for a windowless caller. Returns
     * {@code MemorySegment.NULL} only if neither can be resolved.
     */
    private static MemorySegment defaultParentWindow() {
        ensureUser32();
        try {
            if (getForegroundWindow != null) {
                var foreground = (MemorySegment) getForegroundWindow.invokeExact();
                if (foreground.address() != 0) {
                    LOG.log(Level.TRACE, () -> "anchoring prompt to the foreground window 0x" + Long.toHexString(foreground.address()));
                    return foreground;
                }
            }
            if (getTopWindow != null) {
                var top = (MemorySegment) getTopWindow.invokeExact(MemorySegment.NULL);
                if (top.address() != 0) {
                    LOG.log(Level.TRACE, () -> "anchoring prompt to the top-level window 0x" + Long.toHexString(top.address()));
                    return top;
                }
            }
        } catch (Throwable ignored) {
            // fall through to NULL
        }
        LOG.log(Level.TRACE, "no parent window resolved; anchoring the prompt to NULL");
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
            LOG.log(Level.TRACE, "resolved user32 GetForegroundWindow/GetTopWindow");
        } catch (Throwable throwable) {
            LOG.log(Level.TRACE, "user32 unavailable; the prompt parent window falls back to NULL", throwable);
        }
        user32Resolved = true;
    }
}
