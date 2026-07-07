package com.github.auties00.warden;

/**
 * A handle to an in-flight {@linkplain WardenAuthenticator#getHybridAssertion hybrid-transport} passkey
 * ceremony.
 *
 * <p>Unlike the OS-mediated {@code getAssertion} methods, the hybrid ceremony is Warden's own implementation of
 * the cross-device transport (QR code + Bluetooth), not a call into the platform's WebAuthn service. It runs
 * asynchronously and reports its progress and outcome through the {@link HybridAssertionListener} passed to
 * {@link WardenAuthenticator#getHybridAssertion(PasskeyRequest, HybridAssertionListener)}; this handle exists
 * only to {@linkplain #close() cancel} it. It is {@link AutoCloseable}, so it can be managed with
 * try-with-resources, where {@link #close()} cancels the ceremony if it is still running.
 */
public interface HybridAssertion extends AutoCloseable {
    /**
     * Cancels the ceremony if it has not already finished; cancelling a finished ceremony has no effect. Named
     * {@code close()} so the handle can be managed with try-with-resources.
     */
    @Override
    void close();
}
