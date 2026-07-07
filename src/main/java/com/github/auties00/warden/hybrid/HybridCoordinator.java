package com.github.auties00.warden.hybrid;
import com.github.auties00.warden.hybrid.crypto.HybridCrypto;
import com.github.auties00.warden.hybrid.qr.Fido2Qr;
import com.github.auties00.warden.hybrid.qr.HybridAdvert;
import com.github.auties00.warden.hybrid.tunnel.HybridTunnel;

import com.github.auties00.warden.HybridAssertion;
import com.github.auties00.warden.HybridAssertionListener;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.util.Log;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.URI;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;

/**
 * Runs the platform-independent hybrid (caBLE v2) ceremony on a worker thread and reports it through a
 * {@link HybridAssertionListener}: generate the QR ({@link Fido2Qr}) and emit it; scan for the phone's BLE
 * advertisement ({@link HybridBleScanner}) and decrypt it ({@link HybridAdvert}); derive the tunnel keys and
 * open the {@link HybridTunnel}; run the CTAP get-assertion. The only platform-specific step is the BLE scan,
 * which each backend injects.
 *
 * <p>This is also the {@link HybridAssertion} handle returned to the caller: {@link #close()} interrupts the
 * worker and closes the tunnel, after which no further callback fires.
 */
public final class HybridCoordinator implements HybridAssertion {
    private static final System.Logger LOG = Log.get(HybridCoordinator.class);

    /** The tunnel-server domains this client can resolve (the two assigned ones), for QR key 2. */
    private static final int KNOWN_ASSIGNED_DOMAINS = 2;

    private final PasskeyRequest request;
    private final byte[] clientDataJson;
    private final HybridAssertionListener listener;
    private final HybridBleScanner scanner;

    private volatile Thread worker;
    private volatile HybridTunnel tunnel;
    private volatile boolean cancelled;

    public HybridCoordinator(PasskeyRequest request, byte[] clientDataJson, HybridAssertionListener listener,
                      HybridBleScanner scanner) {
        this.request = request;
        this.clientDataJson = clientDataJson;
        this.listener = listener;
        this.scanner = scanner;
    }

    /**
     * Starts the ceremony on a daemon worker thread.
     */
    public void start() {
        var thread = new Thread(this::run, "warden-hybrid");
        thread.setDaemon(true);
        worker = thread;
        thread.start();
    }

    private void run() {
        LOG.log(Level.INFO, "hybrid (caBLE v2) transport starting");
        try {
            var identity = HybridCrypto.generateIdentityKey();
            var qrSecret = new byte[HybridCrypto.QR_SECRET_SIZE];
            new SecureRandom().nextBytes(qrSecret);
            var qr = Fido2Qr.buildGetAssertionQr(HybridCrypto.compress((ECPublicKey) identity.getPublic()),
                    qrSecret, KNOWN_ASSIGNED_DOMAINS, Instant.now().getEpochSecond(), false);
            LOG.log(Level.DEBUG, () -> "QR built (" + qr.length() + " digits, " + KNOWN_ASSIGNED_DOMAINS
                    + " known domains); emitting to listener");
            listener.onQrCode(qr);

            var eidKey = HybridAdvert.eidKey(qrSecret);
            LOG.log(Level.DEBUG, "scanning for the phone's BLE advertisement");
            var advert = scanner.awaitAdvertisement(candidate -> authenticates(eidKey, candidate), request.timeout());
            ensureActive();
            var decrypted = HybridAdvert.decrypt(eidKey, advert);
            LOG.log(Level.DEBUG, () -> "advertisement matched and decrypted (tunnelDomain=" + decrypted.tunnelDomain() + ")");
            listener.onDeviceDetected();

            // caBLE derivations: the tunnel id uses an empty salt, the PSK uses the whole decrypted EID.
            var tunnelId = HybridCrypto.derive(qrSecret, null, HybridCrypto.DerivedValueType.TUNNEL_ID, HybridCrypto.TUNNEL_ID_SIZE);
            var psk = HybridCrypto.derive(qrSecret, decrypted.plaintextEid(), HybridCrypto.DerivedValueType.PSK, HybridCrypto.PSK_SIZE);
            LOG.log(Level.DEBUG, "tunnel keys derived");
            LOG.log(Level.TRACE, () -> "derivation output lengths: tunnelId=" + tunnelId.length + " psk=" + psk.length);
            var url = URI.create(HybridAdvert.connectUrl(decrypted.tunnelDomain(), decrypted.routingId(), tunnelId));
            LOG.log(Level.DEBUG, () -> "tunnel connecting: domain=" + decrypted.tunnelDomain() + " url=" + url);
            listener.onConnecting();
            var connected = HybridTunnel.open(url, psk, identity, request.timeout());
            tunnel = connected;
            ensureActive();
            LOG.log(Level.DEBUG, "tunnel connected; sending CTAP get-assertion");

            listener.onAssertion(connected.getAssertion(request, clientDataJson, request.timeout()));
            LOG.log(Level.DEBUG, "assertion received and delivered to listener");
            LOG.log(Level.INFO, "hybrid (caBLE v2) transport completed successfully");
        } catch (InterruptedException exception) {
            LOG.log(Level.DEBUG, "hybrid transport cancelled by the caller");
            Thread.currentThread().interrupt(); // cancelled by the caller; report nothing
        } catch (PasskeyException exception) {
            LOG.log(Level.ERROR, "hybrid transport failed", exception);
            fail(exception);
        } catch (RuntimeException | IOException exception) {
            LOG.log(Level.ERROR, "hybrid transport failed", exception);
            fail(new PasskeyFailedException("the hybrid transport failed: " + exception, exception));
        } finally {
            closeTunnel();
        }
    }

    /**
     * Whether a candidate advertisement authenticates under this ceremony's EID key.
     */
    private static boolean authenticates(byte[] eidKey, byte[] candidate) {
        try {
            HybridAdvert.decrypt(eidKey, candidate);
            LOG.log(Level.TRACE, () -> "advertisement candidate authenticated (" + candidate.length + " bytes)");
            return true;
        } catch (RuntimeException ignored) {
            LOG.log(Level.TRACE, () -> "advertisement candidate rejected (" + candidate.length + " bytes)");
            return false;
        }
    }

    private void ensureActive() throws InterruptedException {
        if (cancelled || Thread.interrupted()) {
            throw new InterruptedException();
        }
    }

    private void fail(PasskeyException exception) {
        if (!cancelled) {
            listener.onFailure(exception);
        }
    }

    @Override
    public void close() {
        LOG.log(Level.DEBUG, "cancel requested; interrupting worker and closing tunnel");
        cancelled = true;
        var thread = worker;
        if (thread != null) {
            thread.interrupt();
        }
        closeTunnel();
    }

    private void closeTunnel() {
        var open = tunnel;
        if (open != null) {
            tunnel = null;
            open.close();
        }
    }
}
