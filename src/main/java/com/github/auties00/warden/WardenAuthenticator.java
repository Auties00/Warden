package com.github.auties00.warden;
import com.github.auties00.warden.exception.PasskeyConstraintException;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNotAllowedException;
import com.github.auties00.warden.exception.PasskeyUnavailableException;

import com.github.auties00.warden.backend.AuthenticatorBackends;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;
import java.util.List;
import java.util.Objects;

/**
 * Runs a native passkey (WebAuthn) assertion ceremony against the host operating system's credential service.
 *
 * <p>A passkey assertion proves possession of a credential the relying party registered by signing a
 * server-issued challenge. Warden offers three ways to reach one:
 *
 * <ul>
 *   <li>{@link #getAssertion(PasskeyRequest)}: opens the operating system's own picker across every
 *       transport it offers (a built-in platform authenticator, a connected security key, a nearby phone) and
 *       lets the user choose. This is the general entry point.</li>
 *   <li>{@link #getAuthenticators()} with {@link #getAssertion(PasskeyRequest, Authenticator)}: lists
 *       the authenticators the platform can surface (connected security keys, the platform authenticator, or
 *       a synthetic entry standing for the OS prompt) and asserts against a chosen one.</li>
 *   <li>{@link #getHybridAssertion(PasskeyRequest, HybridAssertionListener)}: drives the
 *       cross-device hybrid transport (QR code + Bluetooth) asynchronously, reporting progress and the result
 *       through a listener.</li>
 * </ul>
 *
 * <p>Not every operation is available, or yet implemented, on every platform; each method's documentation
 * states what it does per operating system and when it throws {@link PasskeyUnavailableException}. See the
 * project README for the full matrix.
 *
 * <p>A window-anchored ceremony (Windows Hello, macOS AuthenticationServices) needs a parent window; Warden
 * resolves one for you (the foreground window on Windows, the application's key window on macOS), so the API
 * takes no window handle.
 *
 * @apiNote {@link #getAssertion} opens a native, user-facing ceremony and blocks the calling thread until the
 * user completes or declines it, so call it off any UI thread; {@link #getHybridAssertion} instead
 * returns immediately and reports through its listener. Implementations are not required to be thread-safe;
 * invoke the blocking methods sequentially.
 */
public interface WardenAuthenticator {
    /**
     * Returns an authenticator bound to the host operating system's native passkey service.
     *
     * @return an authenticator for the current platform; never {@code null}
     * @throws UnsupportedOperationException if the host platform has no supported native passkey service
     * @throws PasskeyException              if the platform service is present but cannot be initialised (for
     *                                       example a missing system library or unresolved symbol)
     */
    static WardenAuthenticator create() throws PasskeyException {
        return AuthenticatorBackends.systemDefault();
    }

    /**
     * Returns whether the host platform has a native passkey service Warden can drive.
     *
     * <p>This only reflects the platform family (Windows, macOS, Linux); it does not load any library, confirm a
     * credential exists, or say which operations are implemented. A {@code true} result does not guarantee
     * {@link #create()} succeeds, only that it will attempt a native backend rather than rejecting the platform
     * outright.
     *
     * @return {@code true} on Windows, macOS and Linux; {@code false} elsewhere
     */
    static boolean isSupported() {
        return AuthenticatorBackends.isSupported();
    }

    /**
     * Returns whether the host platform requires the application to carry a code-signing entitlement for the
     * assertion to work.
     *
     * <p>This is {@code true} only on macOS, whose assertion goes through AuthenticationServices and needs an
     * associated-domains entitlement ({@code webcredentials:<rpId>}) binding the app to the relying party; on
     * Windows and Linux the assertion needs no entitlement. Use it to decide up front whether the platform path
     * can work in your process, or to steer toward {@link #getAuthenticators()} / a security key instead.
     *
     * @return {@code true} on macOS; {@code false} on Windows, Linux, and unsupported platforms
     */
    static boolean isEntitlementRequired() {
        return AuthenticatorBackends.isEntitlementRequired();
    }

    /**
     * Sets the level below which Warden's diagnostic logging is suppressed.
     *
     * <p>Warden logs through {@link System.Logger} under the {@code com.github.auties00.warden}
     * namespace, so an application with a logging framework (SLF4J, Log4j, {@code java.util.logging}) captures
     * and governs the records itself; this call is a convenience for the plain JDK that makes the chosen level
     * visible without configuring {@code java.util.logging} by hand. Logging starts off unless the
     * {@code warden.log.level} system property or the {@code WARDEN_LOG_LEVEL} environment variable is set;
     * continuous-integration builds set it to {@link Level#TRACE}.
     *
     * <p>From most to least detail: {@link Level#TRACE} (every wire step, native call, and crypto-derivation
     * shape, never secret material), {@link Level#DEBUG} (state transitions and flow), {@link Level#INFO}
     * (ceremony lifecycle), {@link Level#WARNING} and {@link Level#ERROR}; {@link Level#OFF} disables logging.
     *
     * @param level the minimum level to emit, or {@link Level#OFF} to disable logging; must not be {@code null}
     */
    static void setLoggingLevel(Level level) {
        Log.configure(Objects.requireNonNull(level, "level"));
    }

    /**
     * Returns Warden's current diagnostic log level, or {@link Level#OFF} when logging is disabled.
     *
     * @return the current logging level; never {@code null}
     */
    static Level loggingLevel() {
        return Log.level();
    }

    /**
     * Runs the ceremony through the operating system's own picker, letting the user choose any transport it
     * offers.
     *
     * <p>Per platform:
     * <ul>
     *   <li><b>Windows</b>: drives {@code webauthn.dll} with no attachment restriction, so Windows shows
     *       its combined prompt (Windows Hello, a security key, and a nearby phone).</li>
     *   <li><b>macOS</b>: drives AuthenticationServices, whose sheet offers the platform passkey plus a
     *       security key and a nearby device under "other options". It requires a Cocoa application with a key
     *       window and an associated-domains entitlement ({@code webcredentials:<rpId>}); without them the
     *       ceremony fails cleanly, surfacing AuthenticationServices' own explanation. AuthenticationServices
     *       builds the {@code clientDataJSON} itself, so {@link PasskeyAssertion#clientDataJson()} is the
     *       credential's own {@code rawClientDataJSON} rather than one derived from
     *       {@link PasskeyRequest#origin()}.</li>
     *   <li><b>Linux</b>: has no system picker, so this combined entry point is unavailable and throws
     *       {@link PasskeyUnavailableException}; enumerate with {@link #getAuthenticators()} and target a key
     *       with {@link #getAssertion(PasskeyRequest, Authenticator)}.</li>
     * </ul>
     *
     * @param request the challenge to assert against; must not be {@code null}
     * @return the produced assertion; never {@code null}
     * @throws NullPointerException        if {@code request} is {@code null}
     * @throws PasskeyNotAllowedException  if the user cancelled, the ceremony timed out, or no usable credential
     *                                     was available
     * @throws PasskeyConstraintException  if the requested user verification could not be satisfied
     * @throws PasskeyUnavailableException if the backend cannot run the ceremony in this configuration
     * @throws PasskeyFailedException      if the ceremony fails for any other reason
     */
    PasskeyAssertion getAssertion(PasskeyRequest request) throws PasskeyException;

    /**
     * Lists the authenticators the platform can surface, so the caller can target one with
     * {@link #getAssertion(PasskeyRequest, Authenticator)}.
     *
     * <p>What the list contains differs per platform, and some entries are synthetic so a working backend never
     * returns an empty-and-useless list:
     * <ul>
     *   <li><b>Windows</b>: a synthetic entry standing for the OS prompt (targeting it runs the combined
     *       picker), plus, on Windows 11 24H2+ (WebAuthn API v9), each authenticator enumerated through
     *       {@code WebAuthNGetAuthenticatorList}; older builds return only the synthetic entry.</li>
     *   <li><b>macOS</b>: a synthetic entry for the platform authenticator (targeting it runs
     *       AuthenticationServices) plus the connected security keys enumerated through IOKit HID.</li>
     *   <li><b>Linux</b>: the roaming FIDO2 security keys connected over USB or NFC, via {@code libfido2};
     *       empty when none are connected.</li>
     * </ul>
     *
     * @return the authenticators this platform can surface; never {@code null}
     * @throws PasskeyUnavailableException if this backend cannot enumerate authenticators
     * @throws PasskeyFailedException      if enumeration fails
     */
    List<Authenticator> getAuthenticators() throws PasskeyException;

    /**
     * Runs the ceremony against a specific authenticator returned by {@link #getAuthenticators()}, with no picker
     * of Warden's own. The {@code clientDataJSON} is built from {@link PasskeyRequest#origin()} except on the
     * macOS platform authenticator, where AuthenticationServices supplies its own.
     *
     * <p>Routing follows the chosen authenticator:
     * <ul>
     *   <li><b>Windows</b>: the synthetic OS-prompt entry runs the combined {@code webauthn.dll} ceremony;
     *       an enumerated authenticator is targeted by its {@code pbAuthenticatorId}, which needs Windows 11
     *       24H2+ (WebAuthn API v9).</li>
     *   <li><b>macOS</b>: the platform entry runs AuthenticationServices; a security key runs a CTAP
     *       {@code authenticatorGetAssertion} over IOKit HID.</li>
     *   <li><b>Linux</b>: asserts against the chosen key through {@code libfido2}; the key drives its own
     *       prompt.</li>
     * </ul>
     *
     * @param request       the challenge to assert against; must not be {@code null}
     * @param authenticator the authenticator to assert against, from {@link #getAuthenticators()}; must not be
     *                      {@code null}
     * @return the produced assertion; never {@code null}
     * @throws NullPointerException        if {@code request} or {@code authenticator} is {@code null}
     * @throws PasskeyNotAllowedException  if the user cancelled, the ceremony timed out, or no usable credential
     *                                     was available
     * @throws PasskeyConstraintException  if the requested user verification could not be satisfied
     * @throws PasskeyUnavailableException if this backend cannot target the chosen authenticator
     * @throws PasskeyFailedException      if the ceremony fails for any other reason
     */
    PasskeyAssertion getAssertion(PasskeyRequest request, Authenticator authenticator) throws PasskeyException;

    /**
     * Starts an asynchronous ceremony against a passkey on a <em>nearby device</em> (the user's phone or tablet)
     * over the cross-device hybrid transport, returning a handle to cancel it.
     *
     * <p>Unlike the blocking {@code getAssertion} methods, this returns immediately: it reports the QR code,
     * progress, and the final assertion (or failure) through {@code listener}, and the returned
     * {@link HybridAssertion} lets the caller cancel a ceremony still in flight. The transport is entitlement-free
     * and builds the {@code clientDataJSON} from {@link PasskeyRequest#origin()}, but it is interactive: it needs
     * a human with an unlocked device in Bluetooth range.
     *
     * @param request  the challenge to assert against; must not be {@code null}
     * @param listener the listener that receives the QR payload, progress, and outcome; must not be {@code null}
     * @return a handle to cancel the ceremony; never {@code null}
     * @throws NullPointerException        if {@code request} or {@code listener} is {@code null}
     * @throws PasskeyUnavailableException if the hybrid transport is not implemented yet on this backend
     * @implNote The hybrid transport is <b>not implemented yet</b> on any backend; every platform currently
     * throws {@link PasskeyUnavailableException}. The signature is public so the contract is stable ahead of the
     * implementation.
     */
    HybridAssertion getHybridAssertion(PasskeyRequest request, HybridAssertionListener listener)
            throws PasskeyException;
}
