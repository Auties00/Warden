package com.github.auties00.warden;

import com.github.auties00.warden.internal.Authenticators;

/**
 * Runs the host operating system's native passkey (WebAuthn) assertion ceremony.
 *
 * <p>A passkey assertion proves possession of a credential the relying party registered by signing a
 * server-issued challenge. Every desktop platform exposes a credential service that can reach a passkey
 * stored on the machine, synced from the user's phone, or reached over the cross-device hybrid transport, and
 * surface the platform's own confirmation UI: Windows Hello through {@code webauthn.dll}, macOS through
 * AuthenticationServices, and Linux through {@code libfido2}. Warden bridges those services behind one
 * contract so a desktop application can satisfy a passkey ceremony with a real platform prompt and no browser.
 *
 * <p>Obtain an authenticator for the current platform with {@link #create()}, build a {@link PasskeyRequest}
 * carrying the relying party, challenge, and ceremony {@code origin}, then call {@link #getAssertion}:
 * {@snippet :
 * var authenticator = WardenAuthenticator.create();
 * var request = PasskeyRequest.of("example.com", challenge, "https://example.com");
 * var assertion = authenticator.getAssertion(request);   // opens the platform prompt and blocks
 * // ship assertion.authenticatorData(), assertion.clientDataJson(), assertion.signature(), ... to the server
 * }
 *
 * @apiNote {@link #getAssertion} opens a native, user-facing prompt and blocks the calling thread until the
 * user completes or declines the ceremony, so call it off any UI thread. It is the caller's responsibility to
 * pick a {@link PasskeyRequest#timeout() timeout} the platform UI honours. Implementations are not required to
 * be thread-safe; invoke {@link #getAssertion} sequentially.
 */
public interface WardenAuthenticator {
    /**
     * The host operating-system family backing an authenticator.
     */
    enum Platform {
        /**
         * Windows, backed by Windows Hello through {@code webauthn.dll}.
         */
        WINDOWS,
        /**
         * macOS, backed by the AuthenticationServices framework.
         */
        MACOS,
        /**
         * Linux, backed by {@code libfido2}.
         */
        LINUX
    }

    /**
     * The {@code nativeWindowHandle} value for "I have no window of my own": the backend anchors the prompt to
     * a platform-chosen default instead. On Windows that is the foreground window, falling back to the
     * top-level window (there is no way to show Windows Hello with no parent window at all); on macOS it is the
     * application's key window; on Linux, where the authenticator drives its own prompt, it is ignored.
     */
    long NO_WINDOW = 0L;

    /**
     * Returns an authenticator bound to the host operating system's native passkey service.
     *
     * @return an authenticator for the current platform; never {@code null}
     * @throws UnsupportedOperationException if the host platform has no supported native passkey service
     * @throws PasskeyException              if the platform service is present but cannot be initialised (for
     *                                       example a missing system library or unresolved symbol)
     */
    static WardenAuthenticator create() throws PasskeyException {
        return Authenticators.systemDefault();
    }

    /**
     * Returns whether the host platform has a native passkey service Warden can drive.
     *
     * <p>This only reflects the platform family (Windows, macOS, Linux); it does not load any library or
     * confirm a credential exists. A {@code true} result does not guarantee {@link #create()} succeeds, only
     * that it will attempt a native backend rather than rejecting the platform outright.
     *
     * @return {@code true} on Windows, macOS and Linux; {@code false} elsewhere
     */
    static boolean isSupported() {
        return Authenticators.isSupported();
    }

    /**
     * Runs the platform passkey ceremony for the given request, returning the assertion it produced.
     *
     * <p>Builds the WebAuthn {@code clientDataJSON} from the request's challenge and {@link
     * PasskeyRequest#origin() origin}, hands the ceremony to the platform credential service (which surfaces
     * its picker and verifies the user), and maps the result into a {@link PasskeyAssertion}. The returned
     * assertion signs the standard WebAuthn signed data, {@code authenticatorData || SHA-256(clientDataJSON)},
     * with the private key of a credential the relying party registered.
     *
     * <p>The {@link PasskeyException} hierarchy is sealed, so the outcomes can be handled exhaustively. The
     * expected "no assertion, but nothing went wrong" cases, the user cancelling, the ceremony timing out, or
     * no usable credential being available, are a {@link PasskeyNotAllowedException} (or one of its leaves
     * where the platform distinguishes them). A {@link PasskeyConstraintException} signals that the requested
     * {@linkplain PasskeyRequest#userVerification() user verification} could not be satisfied, and a
     * {@link PasskeyFailedException} any other genuine failure.
     *
     * @param request            the challenge to assert against; must not be {@code null}
     * @param nativeWindowHandle the native handle of the window to anchor the prompt to (a Win32 {@code HWND}
     *                           on Windows, an {@code NSWindow*} on macOS, ignored on Linux), or
     *                           {@link #NO_WINDOW} to let the backend anchor to a platform-chosen default
     * @return the produced assertion; never {@code null}
     * @throws NullPointerException        if {@code request} is {@code null}
     * @throws PasskeyNotAllowedException  if the user cancelled, the ceremony timed out, or no usable
     *                                     credential was available
     * @throws PasskeyConstraintException  if the requested user verification could not be satisfied
     * @throws PasskeyFailedException      if the ceremony fails for any other reason
     * @apiNote A desktop application should pass its own top-level window's handle so the prompt anchors to it.
     * Passing {@link #NO_WINDOW} is fine for a windowless caller (a console tool): the backend then falls back
     * to a platform default, which on Windows is the foreground or top-level window because
     * {@code webauthn.dll} cannot show Windows Hello with no parent window at all.
     */
    PasskeyAssertion getAssertion(PasskeyRequest request, long nativeWindowHandle) throws PasskeyException;

    /**
     * Returns the operating-system family this authenticator drives.
     *
     * @return the backing platform; never {@code null}
     */
    Platform platform();
}
