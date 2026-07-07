package com.github.auties00.warden.hybrid.crypto;

import com.github.auties00.warden.util.Log;
import java.lang.System.Logger.Level;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;

/**
 * Drives the client (initiator) side of the caBLE v2 {@code Noise_KNpsk0_P256_AESGCM_SHA256} handshake on top of
 * {@link HybridNoise}. {@code KN} means the initiator's static key is known to the responder (it was in the QR
 * code) and the responder has no static key; {@code psk0} mixes the pre-shared key (derived from the QR secret
 * and the BLE nonce) at the start.
 *
 * <p>The exchange is two messages, each {@code 65 + 16} bytes (uncompressed P-256 ephemeral point plus a GCM
 * tag): {@link #buildInitialMessage()} produces the first, {@link #processResponse} consumes the second and
 * yields the {@link HybridTunnelCrypter} for the encrypted CTAP stream.
 */
public final class HybridHandshake {
    private static final System.Logger LOG = Log.get(HybridHandshake.class);
    private static final String PROTOCOL_NAME = "Noise_KNpsk0_P256_AESGCM_SHA256";
    private static final int MESSAGE_SIZE = HybridCrypto.UNCOMPRESSED_PUBLIC_KEY_SIZE + 16;
    private static final byte[] EMPTY_PAYLOAD = new byte[0];
    private static final byte[] PROLOGUE = {1}; // the KNpsk0 prologue byte

    private final HybridNoise noise;
    private final KeyPair identity;
    private final KeyPair ephemeral;

    /**
     * @param psk      the 32-byte pre-shared key
     * @param identity the client's static identity key, whose public point was published in the QR code
     */
    public HybridHandshake(byte[] psk, KeyPair identity) {
        LOG.log(Level.DEBUG, "KNpsk0 handshake: initializing initiator state");
        LOG.log(Level.TRACE, () -> "KNpsk0 setup: protocol=" + PROTOCOL_NAME + ", prologue=1 byte, pskLen=" + psk.length + " bytes");
        this.identity = identity;
        this.ephemeral = HybridCrypto.generateIdentityKey();
        this.noise = new HybridNoise();
        noise.initialize(PROTOCOL_NAME);
        noise.mixHash(PROLOGUE);
        noise.mixHash(HybridCrypto.uncompressed((ECPublicKey) identity.getPublic())); // pre-message: -> s
        noise.mixKeyAndHash(psk);
    }

    /**
     * Builds the initiator's first handshake message: the ephemeral public point followed by an authenticated
     * empty payload.
     */
    public byte[] buildInitialMessage() {
        LOG.log(Level.DEBUG, "KNpsk0 initiator: building initial handshake message (-> e, es)");
        var ephemeralPublic = HybridCrypto.uncompressed((ECPublicKey) ephemeral.getPublic());
        noise.mixHash(ephemeralPublic);
        noise.mixKey(ephemeralPublic);
        var right = noise.encryptAndHash(EMPTY_PAYLOAD);
        var message = new byte[ephemeralPublic.length + right.length];
        System.arraycopy(ephemeralPublic, 0, message, 0, ephemeralPublic.length);
        System.arraycopy(right, 0, message, ephemeralPublic.length, right.length);
        LOG.log(Level.TRACE, () -> "KNpsk0 initial message built: " + message.length + " bytes (ephemeral="
                + ephemeralPublic.length + " + tag)");
        return message;
    }

    /**
     * Processes the responder's reply and returns the cipher for the post-handshake tunnel.
     *
     * @throws IllegalArgumentException if the response is malformed or fails authentication
     */
    public HybridTunnelCrypter processResponse(byte[] response) {
        LOG.log(Level.DEBUG, "KNpsk0 initiator: processing responder message (-> e, ee, se)");
        LOG.log(Level.TRACE, () -> "KNpsk0 response size: " + response.length + " bytes (expected " + MESSAGE_SIZE + ")");
        if (response.length != MESSAGE_SIZE) {
            LOG.log(Level.WARNING, () -> "KNpsk0: unexpected handshake response size: " + response.length);
            throw new IllegalArgumentException("unexpected handshake response size: " + response.length);
        }
        var peerPublic = Arrays.copyOfRange(response, 0, HybridCrypto.UNCOMPRESSED_PUBLIC_KEY_SIZE);
        var ciphertext = Arrays.copyOfRange(response, HybridCrypto.UNCOMPRESSED_PUBLIC_KEY_SIZE, response.length);
        var peerKey = HybridCrypto.decodePublicKey(peerPublic);

        noise.mixHash(peerPublic);
        noise.mixKey(peerPublic);
        noise.mixKey(HybridCrypto.ecdh(ephemeral.getPrivate(), peerKey)); // ee
        noise.mixKey(HybridCrypto.ecdh(identity.getPrivate(), peerKey));  // se
        noise.decryptAndHash(ciphertext); // handshake payload, currently unused

        var keys = noise.trafficKeys();
        LOG.log(Level.DEBUG, "KNpsk0 handshake complete: transport keys split, tunnel crypter ready");
        return new HybridTunnelCrypter(keys[0], keys[1]);
    }
}
