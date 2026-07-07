package com.github.auties00.warden.hybrid;
import com.github.auties00.warden.hybrid.crypto.HybridCrypto;
import com.github.auties00.warden.hybrid.qr.Fido2QrPayload;
import com.github.auties00.warden.hybrid.qr.QrDigits;

import com.github.auties00.warden.HybridAssertionListener;
import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the platform-independent {@link HybridCoordinator} orchestration with a fake BLE scanner: it emits a
 * well-formed QR, drives the scanner, routes a scan failure to {@code onFailure}, and stays silent after
 * {@link HybridCoordinator#close()} (the live tunnel step needs a real server and phone, so it is not covered
 * here).
 */
class HybridCoordinatorTest {
    private static PasskeyRequest request() {
        return new PasskeyRequest("example.com", new byte[]{1, 2, 3}, "https://example.com");
    }

    /**
     * Records callbacks; {@link #terminal} fires once the ceremony ends (assertion or failure).
     */
    private static final class RecordingListener implements HybridAssertionListener {
        final List<String> events = new CopyOnWriteArrayList<>();
        final AtomicReference<String> qr = new AtomicReference<>();
        final AtomicReference<PasskeyException> failure = new AtomicReference<>();
        final CountDownLatch terminal = new CountDownLatch(1);

        @Override
        public void onQrCode(String fidoUrl) {
            qr.set(fidoUrl);
            events.add("qr");
        }

        @Override
        public void onDeviceDetected() {
            events.add("device");
        }

        @Override
        public void onConnecting() {
            events.add("connecting");
        }

        @Override
        public void onAssertion(PasskeyAssertion assertion) {
            events.add("assertion");
            terminal.countDown();
        }

        @Override
        public void onFailure(PasskeyException reason) {
            failure.set(reason);
            events.add("failure");
            terminal.countDown();
        }
    }

    @Test
    @DisplayName("emits a valid QR, then routes a scan failure to onFailure")
    void emitsQrThenReportsFailure() throws Exception {
        var listener = new RecordingListener();
        HybridBleScanner scanner = (matches, timeout) -> {
            throw new PasskeyTimedOutException("no device appeared");
        };

        var coordinator = new HybridCoordinator(request(), "{}".getBytes(UTF_8), listener, scanner);
        coordinator.start();

        assertTrue(listener.terminal.await(5, TimeUnit.SECONDS), "ceremony should finish");
        assertEquals(List.of("qr", "failure"), listener.events);
        assertInstanceOf(PasskeyTimedOutException.class, listener.failure.get());

        assertTrue(listener.qr.get().startsWith("FIDO:/"));
        var payload = Fido2QrPayload.decode(QrDigits.decode(listener.qr.get()));
        assertEquals(HybridCrypto.COMPRESSED_PUBLIC_KEY_SIZE, payload.publicKey().length);
        assertEquals(HybridCrypto.QR_SECRET_SIZE, payload.secret().length);
        assertEquals("ga", payload.requestType());
    }

    @Test
    @DisplayName("cancel interrupts the scan and reports nothing")
    void cancelStaysSilent() throws Exception {
        var listener = new RecordingListener();
        var scanEntered = new CountDownLatch(1);
        HybridBleScanner scanner = (matches, timeout) -> {
            scanEntered.countDown();
            Thread.sleep(10_000); // interrupted by close()
            return new byte[HybridCrypto.ADVERT_SIZE];
        };

        var coordinator = new HybridCoordinator(request(), "{}".getBytes(UTF_8), listener, scanner);
        coordinator.start();

        assertTrue(scanEntered.await(5, TimeUnit.SECONDS), "scan should start");
        coordinator.close();

        assertFalse(listener.terminal.await(500, TimeUnit.MILLISECONDS), "no callback after cancel");
        assertFalse(listener.events.contains("failure"));
        assertFalse(listener.events.contains("assertion"));
    }
}
