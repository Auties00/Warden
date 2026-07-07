package com.github.auties00.warden.hybrid.tunnel;

import com.github.auties00.warden.util.Log;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * The caBLE tunnel WebSocket, built on the JDK's {@link java.net.http.WebSocket}, which handles TLS, RFC 6455
 * framing, client-to-server masking, ping/pong, and fragmentation. The asynchronous listener is bridged to a
 * blocking {@link #receiveBinary()} through an inbox queue so the single-threaded tunnel can drive it linearly.
 *
 * <p>The tunnel server ({@code cable.ua5v.com}) answers a bare automated client with HTTP&nbsp;418, so the
 * upgrade sends an {@code Origin} and a browser {@code User-Agent}. The JDK's client always attaches a
 * {@code User-Agent} (it cannot be omitted), so a browser value is the closest match to a real Chrome caBLE
 * client; this needs verifying on hardware against the live tunnel.
 */
public final class HybridWebSocket implements AutoCloseable {
    private static final System.Logger LOG = Log.get(HybridWebSocket.class);
    private static final String USER_AGENT =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                    + "Chrome/120.0.0.0 Safari/537.36";

    /** Placed on the inbox by the listener when the peer closes the connection. */
    private static final Object CLOSED = new Object();

    private final HttpClient client;
    private final WebSocket webSocket;
    private final LinkedBlockingQueue<Object> inbox;
    private final long readTimeoutMillis;

    private HybridWebSocket(HttpClient client, WebSocket webSocket, LinkedBlockingQueue<Object> inbox,
                           long readTimeoutMillis) {
        this.client = client;
        this.webSocket = webSocket;
        this.inbox = inbox;
        this.readTimeoutMillis = readTimeoutMillis;
    }

    /**
     * Opens a TLS connection and performs the WebSocket upgrade, requesting {@code subprotocol}.
     *
     * @throws IOException        if the connection fails or is interrupted
     * @throws HandshakeException if the server answers the upgrade with a non-{@code 101} status (the status is
     *                            carried so the caller can distinguish a retryable {@code 418} from a hard failure)
     */
    public static HybridWebSocket connect(URI url, String subprotocol, Duration timeout) throws IOException {
        LOG.log(Level.DEBUG, () -> "connecting tunnel WebSocket to " + url + ", subprotocol " + subprotocol);
        var inbox = new LinkedBlockingQueue<>();
        var client = HttpClient.newBuilder().connectTimeout(timeout).build();
        var connected = false;
        try {
            var webSocket = client.newWebSocketBuilder()
                    .connectTimeout(timeout)
                    .subprotocols(subprotocol)
                    .header("Origin", "wss://" + url.getHost())
                    .header("User-Agent", USER_AGENT)
                    .buildAsync(url, new InboxListener(inbox))
                    .get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            connected = true;
            LOG.log(Level.DEBUG, "tunnel WebSocket connected");
            return new HybridWebSocket(client, webSocket, inbox, timeout.toMillis());
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while connecting the tunnel WebSocket", exception);
        } catch (TimeoutException exception) {
            throw new IOException("timed out connecting the tunnel WebSocket", exception);
        } catch (ExecutionException exception) {
            if (exception.getCause() instanceof WebSocketHandshakeException handshake && handshake.getResponse() != null) {
                var status = handshake.getResponse().statusCode();
                LOG.log(Level.DEBUG, () -> "tunnel WebSocket handshake rejected: HTTP " + status);
                throw new HandshakeException(status, "tunnel WebSocket handshake rejected: HTTP " + status);
            }
            throw new IOException("the tunnel WebSocket connect failed", exception.getCause());
        } finally {
            if (!connected) {
                client.close();
            }
        }
    }

    /**
     * Sends a binary message, blocking until it has been handed to the socket.
     */
    public void sendBinary(byte[] payload) throws IOException {
        LOG.log(Level.TRACE, () -> "sending binary message of " + payload.length + " bytes");
        try {
            webSocket.sendBinary(ByteBuffer.wrap(payload), true).get();
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while sending on the tunnel WebSocket", exception);
        } catch (ExecutionException exception) {
            throw new IOException("the tunnel WebSocket send failed", exception.getCause());
        }
    }

    /**
     * Reads the next binary data frame; returns {@code null} on close. The {@link Frame} carries the payload and
     * whether it is the last frame of its message (the FIN bit), so a single-frame message is forwarded without a
     * copy and only a fragmented one is reassembled by the caller.
     *
     * @throws SocketTimeoutException if no frame arrives within the read timeout
     */
    public Frame receiveBinary() throws IOException {
        Object signal;
        try {
            signal = inbox.poll(readTimeoutMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while receiving on the tunnel WebSocket", exception);
        }
        if (signal == null) {
            throw new SocketTimeoutException("the tunnel WebSocket produced no frame within the read timeout");
        }
        return switch (signal) {
            case Frame frame -> frame;
            case Throwable error -> throw new IOException("the tunnel WebSocket errored", error);
            default -> null; // CLOSED
        };
    }

    @Override
    public void close() {
        LOG.log(Level.DEBUG, "closing tunnel WebSocket");
        webSocket.abort();
        client.close();
    }

    /**
     * One received binary data frame: its {@code payload} and whether it is the {@code last} frame of the message
     * (the WebSocket FIN bit). A single-frame message is one {@code last} frame; a fragmented message is a run of
     * non-last frames ending in a {@code last} one.
     */
    public record Frame(byte[] payload, boolean last) {}

    /**
     * Bridges the asynchronous {@link WebSocket.Listener} callbacks onto the blocking {@link #inbox}. The JDK
     * answers pings and drops pongs itself, so only binary data, close, and error need forwarding.
     */
    private record InboxListener(LinkedBlockingQueue<Object> inbox) implements WebSocket.Listener {
        @Override
        public void onOpen(WebSocket webSocket) {
            webSocket.request(Long.MAX_VALUE);
        }

        @Override
        public CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
            var payload = new byte[data.remaining()];
            data.get(payload);
            inbox.add(new Frame(payload, last));
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            inbox.add(CLOSED);
            return null;
        }

        @Override
        public void onError(WebSocket webSocket, Throwable error) {
            inbox.add(error);
        }
    }

    /**
     * Thrown when the server answers the upgrade with something other than {@code 101}; carries the HTTP status
     * so the caller can distinguish a retryable "peer not ready" ({@code 418}) from a hard failure.
     */
    public static final class HandshakeException extends IOException {
        final int statusCode;

        HandshakeException(int statusCode, String message) {
            super(message);
            this.statusCode = statusCode;
        }
    }
}
