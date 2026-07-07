package com.github.auties00.warden.hybrid.tunnel;
import com.github.auties00.warden.hybrid.crypto.HybridHandshake;
import com.github.auties00.warden.hybrid.crypto.HybridTunnelCrypter;
import com.github.auties00.warden.util.Log;
import com.github.auties00.warden.webauthn.ClientData;
import com.github.auties00.warden.webauthn.Ctap2;
import com.github.auties00.warden.webauthn.Ctap2GetAssertionRequest;
import com.github.auties00.warden.webauthn.Ctap2GetAssertionResponse;

import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyTimedOutException;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.security.KeyPair;
import java.time.Duration;

/**
 * The caBLE v2 tunnel: a {@code wss://} connection to the tunnel server (via the hand-written
 * {@link HybridWebSocket}, so no dependency), the Noise {@link HybridHandshake} over it, and the
 * {@link HybridTunnelCrypter}-framed CTAP2 exchange. Messages carry a leading {@code MessageType} byte
 * ({@code 1 = CTAP}); a CTAP frame is that byte, then the command/status byte, then the CBOR.
 *
 * <p>The framing ({@link #frameGetAssertion}, {@link #parseGetAssertion}) is transport-independent and unit
 * tested; the live socket is exercised end-to-end once a BLE scanner supplies a real advert.
 */
public final class HybridTunnel implements AutoCloseable {
    private static final System.Logger LOG = Log.get(HybridTunnel.class);
    public static final String SUBPROTOCOL = "fido.cable";
    private static final byte MESSAGE_TYPE_CTAP = 1;
    private static final int PEER_NOT_READY = 418;
    private static final long RETRY_INTERVAL_MILLIS = 1000;

    private final HybridWebSocket webSocket;
    private final HybridTunnelCrypter crypter;

    private HybridTunnel(HybridWebSocket webSocket, HybridTunnelCrypter crypter) {
        this.webSocket = webSocket;
        this.crypter = crypter;
    }

    /**
     * Frames a get-assertion request: {@code [MessageType.CTAP] || Ctap2 authenticatorGetAssertion}.
     */
    public static byte[] frameGetAssertion(PasskeyRequest request, byte[] clientDataHash) {
        var message = new Ctap2GetAssertionRequest(request, clientDataHash);
        var frame = new byte[1 + message.byteSize()];
        frame[0] = MESSAGE_TYPE_CTAP;
        message.toByteArray(frame, 1);
        return frame;
    }

    /**
     * Parses a decrypted tunnel message as a get-assertion response.
     *
     * @throws PasskeyException if the type is wrong, the CTAP status is non-zero, or the response is malformed
     */
    public static PasskeyAssertion parseGetAssertion(byte[] message, PasskeyRequest request, byte[] clientDataJson)
            throws PasskeyException {
        if (message.length < 2) {
            throw new PasskeyFailedException("truncated tunnel message");
        }
        if ((message[0] & 0xFF) != MESSAGE_TYPE_CTAP) {
            throw new PasskeyFailedException("unexpected tunnel message type 0x" + Integer.toHexString(message[0] & 0xFF));
        }
        var status = message[1] & 0xFF;
        if (status != 0) {
            throw Ctap2.error(status);
        }
        return Ctap2GetAssertionResponse.decode(message, 2).toAssertion(request, clientDataJson);
    }

    /**
     * Whether a decrypted tunnel message is a CTAP frame (as opposed to an update/linking message).
     */
    public static boolean isCtap(byte[] message) {
        return message.length > 0 && (message[0] & 0xFF) == MESSAGE_TYPE_CTAP;
    }

    /**
     * Connects to {@code url}, runs the Noise handshake, and returns the ready tunnel.
     *
     * @throws IOException if the socket fails to connect or the handshake does not complete
     */
    public static HybridTunnel open(URI url, byte[] psk, KeyPair identity, Duration timeout) throws IOException {
        var deadline = System.nanoTime() + timeout.toNanos();
        HybridWebSocket.HandshakeException lastRejection = null;
        var attempt = 0;
        while (System.nanoTime() < deadline) {
            var attemptNumber = ++attempt;
            LOG.log(Level.DEBUG, () -> "connecting to hybrid tunnel " + url + " (attempt " + attemptNumber + ")");
            HybridWebSocket webSocket;
            try {
                webSocket = HybridWebSocket.connect(url, SUBPROTOCOL, timeout);
            } catch (HybridWebSocket.HandshakeException rejection) {
                if (rejection.statusCode != PEER_NOT_READY) {
                    LOG.log(Level.ERROR, () -> "hybrid tunnel connect rejected (HTTP " + rejection.statusCode + ")", rejection);
                    throw rejection;
                }
                // The phone registers its side of the tunnel only after the user approves on it, so 418 here
                // means "peer not ready"; wait and retry until it appears or the ceremony times out.
                LOG.log(Level.WARNING, () -> "tunnel peer not ready (HTTP 418); retrying (attempt " + attemptNumber + ")");
                lastRejection = rejection;
                try {
                    Thread.sleep(RETRY_INTERVAL_MILLIS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new IOException("hybrid tunnel connect was interrupted", interrupted);
                }
                continue;
            }
            var ready = false;
            try {
                LOG.log(Level.DEBUG, "beginning Noise handshake");
                var handshake = new HybridHandshake(psk, identity);
                var initialMessage = handshake.buildInitialMessage();
                LOG.log(Level.TRACE, () -> "sending Noise initial message (" + initialMessage.length + " bytes)");
                webSocket.sendBinary(initialMessage);
                var response = receiveMessage(webSocket);
                if (response == null) {
                    throw new IOException("the tunnel closed during the Noise handshake");
                }
                LOG.log(Level.TRACE, () -> "received Noise handshake response (" + response.length + " bytes)");
                var tunnel = new HybridTunnel(webSocket, handshake.processResponse(response));
                ready = true;
                LOG.log(Level.DEBUG, "Noise handshake complete");
                LOG.log(Level.INFO, "hybrid tunnel connected");
                return tunnel;
            } finally {
                if (!ready) {
                    webSocket.close();
                }
            }
        }
        var failure = lastRejection != null ? lastRejection
                : new IOException("the nearby device never connected to the tunnel");
        LOG.log(Level.ERROR, "hybrid tunnel never became ready before the ceremony timed out", failure);
        throw failure;
    }

    /**
     * Reads one full tunnel message, reassembling a fragmented one but forwarding a single-frame message (the
     * caBLE norm) without a copy. Returns {@code null} if the tunnel closed before a frame arrived.
     */
    private static byte[] receiveMessage(HybridWebSocket webSocket) throws IOException {
        var frame = webSocket.receiveBinary();
        if (frame == null) {
            return null;
        }
        if (frame.last()) {
            return frame.payload();
        }
        var message = new ByteArrayOutputStream();
        message.writeBytes(frame.payload());
        do {
            frame = webSocket.receiveBinary();
            if (frame == null) {
                throw new EOFException("the tunnel closed mid-message");
            }
            message.writeBytes(frame.payload());
        } while (!frame.last());
        return message.toByteArray();
    }

    /**
     * Sends a get-assertion over the tunnel and waits for the CTAP response, skipping any interleaved
     * update/linking messages.
     */
    public PasskeyAssertion getAssertion(PasskeyRequest request, byte[] clientDataJson, Duration timeout)
            throws PasskeyException {
        var clientDataHash = ClientData.sha256(clientDataJson);
        try {
            var frame = frameGetAssertion(request, clientDataHash);
            LOG.log(Level.DEBUG, "sending get-assertion over the hybrid tunnel");
            LOG.log(Level.TRACE, () -> "get-assertion CTAP frame is " + frame.length + " bytes");
            webSocket.sendBinary(crypter.encrypt(frame));
            while (true) {
                var encrypted = receiveMessage(webSocket);
                if (encrypted == null) {
                    throw new PasskeyFailedException("the nearby device closed the tunnel before answering");
                }
                var message = crypter.decrypt(encrypted);
                LOG.log(Level.TRACE, () -> "decrypted tunnel message is " + message.length + " bytes");
                if (isCtap(message)) {
                    LOG.log(Level.DEBUG, "received get-assertion response");
                    var assertion = parseGetAssertion(message, request, clientDataJson);
                    LOG.log(Level.INFO, "hybrid assertion obtained");
                    return assertion;
                }
                LOG.log(Level.DEBUG, "skipping non-CTAP tunnel message");
            }
        } catch (SocketTimeoutException exception) {
            LOG.log(Level.ERROR, "the nearby device did not respond to the get-assertion in time", exception);
            throw new PasskeyTimedOutException("the nearby device did not respond in time");
        } catch (IOException exception) {
            LOG.log(Level.ERROR, "the hybrid tunnel failed during get-assertion", exception);
            throw new PasskeyFailedException("the hybrid tunnel failed: " + exception, exception);
        }
    }

    @Override
    public void close() {
        webSocket.close();
    }

}
