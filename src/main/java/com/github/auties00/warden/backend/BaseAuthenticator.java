package com.github.auties00.warden.backend;
import com.github.auties00.warden.hybrid.HybridBleScanner;
import com.github.auties00.warden.hybrid.HybridCoordinator;
import com.github.auties00.warden.webauthn.ClientData;

import com.github.auties00.warden.Authenticator;
import com.github.auties00.warden.HybridAssertion;
import com.github.auties00.warden.HybridAssertionListener;
import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyUnavailableException;
import com.github.auties00.warden.util.Log;
import com.github.auties00.warden.WardenAuthenticator;

import java.lang.System.Logger.Level;
import java.util.List;
import java.util.Objects;

/**
 * Shared base for every platform {@link WardenAuthenticator}. It performs the argument null-checks and builds
 * the WebAuthn {@code clientDataJSON} once per ceremony, leaving each backend to drive only the operations it
 * actually supports.
 *
 * <p>The public methods are {@code final} and share this preamble; each delegates to a package-private hook
 * ({@link #combinedAssertion}, {@link #authenticators}, {@link #authenticatorAssertion}). The hybrid ceremony
 * is shared, {@link #hybridAssertion} drives it through {@link HybridCoordinator}, so a backend supplies only
 * its Bluetooth scanner via {@link #hybridBleScanner()}. Each hook defaults to throwing
 * {@link PasskeyUnavailableException}, so a backend implements only what it can drive and every other operation
 * reports itself unavailable with a clear message rather than silently misbehaving. A window-anchored backend
 * resolves its own parent window, so the hooks take no window handle.
 */
public abstract class BaseAuthenticator implements WardenAuthenticator {
    private static final System.Logger LOG = Log.get(BaseAuthenticator.class);

    @Override
    public final PasskeyAssertion getAssertion(PasskeyRequest request) throws PasskeyException {
        Objects.requireNonNull(request, "request must not be null");
        LOG.log(Level.INFO, () -> "getAssertion ceremony starting for rpId=" + request.relyingPartyId());
        var clientDataJson = ClientData.build(request.challenge(), request.origin());
        LOG.log(Level.DEBUG, () -> "Built clientDataJSON (" + clientDataJson.length
                + " bytes); dispatching to the combined-picker hook");
        var assertion = combinedAssertion(request, clientDataJson);
        LOG.log(Level.INFO, () -> "getAssertion ceremony completed for rpId=" + request.relyingPartyId());
        return assertion;
    }

    @Override
    public final List<Authenticator> getAuthenticators() throws PasskeyException {
        LOG.log(Level.INFO, "getAuthenticators enumeration starting");
        var authenticators = authenticators();
        LOG.log(Level.DEBUG, () -> "getAuthenticators enumeration returned "
                + authenticators.size() + " authenticator(s)");
        LOG.log(Level.INFO, "getAuthenticators enumeration completed");
        return authenticators;
    }

    @Override
    public final PasskeyAssertion getAssertion(PasskeyRequest request, Authenticator authenticator)
            throws PasskeyException {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(authenticator, "authenticator must not be null");
        LOG.log(Level.INFO, () -> "getAssertion (targeted) ceremony starting for rpId=" + request.relyingPartyId());
        var clientDataJson = ClientData.build(request.challenge(), request.origin());
        LOG.log(Level.DEBUG, () -> "Built clientDataJSON (" + clientDataJson.length
                + " bytes); dispatching to the authenticator-targeted hook");
        var assertion = authenticatorAssertion(request, clientDataJson, authenticator);
        LOG.log(Level.INFO, () -> "getAssertion (targeted) ceremony completed for rpId=" + request.relyingPartyId());
        return assertion;
    }

    @Override
    public final HybridAssertion getHybridAssertion(PasskeyRequest request, HybridAssertionListener listener)
            throws PasskeyException {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        LOG.log(Level.INFO, () -> "getHybridAssertion ceremony starting for rpId=" + request.relyingPartyId());
        var clientDataJson = ClientData.build(request.challenge(), request.origin());
        LOG.log(Level.DEBUG, () -> "Built clientDataJSON (" + clientDataJson.length
                + " bytes); dispatching to the hybrid (nearby-device) hook");
        var assertion = hybridAssertion(request, clientDataJson, listener);
        LOG.log(Level.INFO, () -> "getHybridAssertion ceremony launched for rpId=" + request.relyingPartyId());
        return assertion;
    }

    /**
     * Runs the operating system's combined picker ceremony. The default reports it unavailable.
     *
     * @param request        the validated request
     * @param clientDataJson the {@code clientDataJSON} the assertion must sign over
     * @return the produced assertion; never {@code null}
     * @throws PasskeyException if the ceremony does not produce an assertion
     */
    protected PasskeyAssertion combinedAssertion(PasskeyRequest request, byte[] clientDataJson) throws PasskeyException {
        throw new PasskeyUnavailableException("this backend cannot open a combined passkey picker");
    }

    /**
     * Lists the authenticators the backend can surface. The default reports enumeration unavailable.
     *
     * @return the authenticators; never {@code null}
     * @throws PasskeyException if enumeration is unavailable or fails
     */
    protected List<Authenticator> authenticators() throws PasskeyException {
        throw new PasskeyUnavailableException("this backend cannot enumerate authenticators");
    }

    /**
     * Runs the ceremony against a specific authenticator. The default reports targeting unavailable.
     *
     * @param request        the validated request
     * @param clientDataJson the {@code clientDataJSON} the assertion must sign over
     * @param authenticator  the authenticator to assert against
     * @return the produced assertion; never {@code null}
     * @throws PasskeyException if the ceremony does not produce an assertion
     */
    protected PasskeyAssertion authenticatorAssertion(PasskeyRequest request, byte[] clientDataJson, Authenticator authenticator)
            throws PasskeyException {
        throw new PasskeyUnavailableException("this backend cannot target a specific authenticator");
    }

    /**
     * Starts the nearby-device (hybrid) ceremony. The QR, tunnel, and CTAP steps are platform independent and
     * driven by {@link HybridCoordinator}; the only backend-specific piece is the Bluetooth scan, obtained from
     * {@link #hybridBleScanner()}. If no scanner is available the ceremony reports itself unavailable before it
     * starts.
     *
     * @param request        the validated request
     * @param clientDataJson the {@code clientDataJSON} the assertion must sign over
     * @param listener       the listener for progress and outcome
     * @return a handle to cancel the ceremony; never {@code null}
     * @throws PasskeyException if the ceremony cannot be started
     */
    protected HybridAssertion hybridAssertion(PasskeyRequest request, byte[] clientDataJson,
                                          HybridAssertionListener listener) throws PasskeyException {
        var coordinator = new HybridCoordinator(request, clientDataJson, listener, hybridBleScanner());
        coordinator.start();
        return coordinator;
    }

    /**
     * Returns the Bluetooth Low Energy scanner used to detect the phone during a hybrid ceremony. The default
     * reports it unavailable; a backend overrides it once it can watch for BLE advertisements.
     *
     * @return the platform BLE scanner; never {@code null}
     * @throws PasskeyException if the platform has no BLE scanner
     */
    protected HybridBleScanner hybridBleScanner() throws PasskeyException {
        throw new PasskeyUnavailableException(
                "the nearby-device (hybrid transport / caBLE) path has no Bluetooth scanner on this platform yet");
    }
}
