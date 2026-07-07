package com.github.auties00.warden.hybrid;

import com.github.auties00.warden.exception.PasskeyException;

import java.time.Duration;
import java.util.function.Predicate;

/**
 * The one platform-specific piece of the hybrid transport: scanning for the Bluetooth Low Energy advertisement
 * the phone broadcasts after it scans the QR code. Everything else in the ceremony, the QR, the tunnel, the
 * CTAP exchange, is platform independent (see {@link HybridCoordinator}). Each backend supplies an
 * implementation once it can watch for BLE advertisements; until then the ceremony reports itself unavailable.
 */
@FunctionalInterface
public interface HybridBleScanner {
    /**
     * Scans for the caBLE advertisement and returns its 20-byte service-data payload.
     *
     * <p>The scanner offers each candidate advertisement to {@code matches} (which authenticates it against this
     * ceremony's key); the first accepted one is returned. Implementations must stop and throw
     * {@link InterruptedException} when the calling thread is interrupted, so the ceremony can be cancelled.
     *
     * @param matches accepts a candidate 20-byte advertisement that belongs to this ceremony
     * @param timeout how long to scan before giving up
     * @return the matching 20-byte advertisement
     * @throws PasskeyException     if scanning fails or times out
     * @throws InterruptedException if the ceremony was cancelled
     */
    byte[] awaitAdvertisement(Predicate<byte[]> matches, Duration timeout) throws PasskeyException, InterruptedException;
}
