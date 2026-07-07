package com.github.auties00.warden;
import com.github.auties00.warden.exception.PasskeyException;

/**
 * Receives the progress and outcome of a {@linkplain WardenAuthenticator#getHybridAssertion hybrid-transport}
 * passkey ceremony, Warden's own cross-device flow, not an OS-mediated one.
 *
 * <p>The cross-device hybrid transport (the FIDO CTAP&nbsp;2.2 "sign in with a phone" flow, historically caBLE)
 * is interactive and multi-stage: the client shows a QR code, the device scans it and does a Bluetooth
 * proximity check, an encrypted tunnel is established, and the device finally produces the assertion. Because
 * the ceremony runs asynchronously, its result is delivered through {@link #onAssertion(PasskeyAssertion)} on
 * success or {@link #onFailure(PasskeyException)} on failure, rather than returned.
 *
 * <p>Every callback runs on the ceremony's worker thread; keep them quick and non-blocking. Rendering the QR
 * code is the caller's responsibility.
 *
 * @apiNote The hybrid transport is implemented on all three platforms (Warden's own caBLE v2: QR, a
 * Noise-tunnelled WebSocket, and a per-platform Bluetooth scan) but has not yet been verified on real hardware,
 * so treat it as experimental.
 */
public interface HybridAssertionListener {
    /**
     * Called once with the {@code FIDO:/…} URL the caller must render as a QR code for the user to scan.
     *
     * @param fidoUrl the {@code FIDO:/…} hybrid-transport URL to encode as a QR code; never {@code null}
     */
    void onQrCode(String fidoUrl);

    /**
     * Called after the device has scanned the QR code and the Bluetooth proximity check has succeeded, before
     * the encrypted tunnel is established.
     */
    void onDeviceDetected();

    /**
     * Called while the encrypted tunnel to the device is being established, after {@link #onDeviceDetected()}.
     */
    void onConnecting();

    /**
     * Called with the produced assertion when the ceremony completes successfully.
     *
     * @param assertion the produced assertion; never {@code null}
     */
    void onAssertion(PasskeyAssertion assertion);

    /**
     * Called with the failure when the ceremony ends without an assertion: the user cancelled or dismissed the
     * ceremony, it timed out, or a transport error occurred.
     *
     * @param failure the reason the ceremony produced no assertion; never {@code null}
     */
    void onFailure(PasskeyException failure);
}
