package com.github.auties00.warden.hybrid.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.interfaces.ECPublicKey;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Drives the {@link HybridHandshake} initiator against a mirror responder built directly on {@link HybridNoise},
 * verifying the full {@code KNpsk0} exchange completes and that both sides agree on the tunnel keys, the
 * strongest check possible without a real phone, since a single ordering or nonce error breaks agreement.
 */
class HybridHandshakeTest {
    @Test
    @DisplayName("initiator and mirror responder agree on tunnel keys and exchange frames both ways")
    void fullHandshake() {
        var identity = HybridCrypto.generateIdentityKey();
        var identityPublic = HybridCrypto.uncompressed((ECPublicKey) identity.getPublic());
        var psk = new byte[32];
        for (var i = 0; i < psk.length; i++) {
            psk[i] = (byte) (i * 7 + 1);
        }

        // Initiator: build message 1.
        var initiator = new HybridHandshake(psk, identity);
        var message1 = initiator.buildInitialMessage();

        // Responder mirror: same pre-handshake mixing, then consume message 1 and build message 2.
        var responderEphemeral = HybridCrypto.generateIdentityKey();
        var noise = new HybridNoise();
        noise.initialize("Noise_KNpsk0_P256_AESGCM_SHA256");
        noise.mixHash(new byte[]{1});
        noise.mixHash(identityPublic);
        noise.mixKeyAndHash(psk);

        var initiatorEphemeralPublic = Arrays.copyOfRange(message1, 0, HybridCrypto.UNCOMPRESSED_PUBLIC_KEY_SIZE);
        var initiatorTag = Arrays.copyOfRange(message1, HybridCrypto.UNCOMPRESSED_PUBLIC_KEY_SIZE, message1.length);
        var initiatorEphemeralKey = HybridCrypto.decodePublicKey(initiatorEphemeralPublic);
        noise.mixHash(initiatorEphemeralPublic);
        noise.mixKey(initiatorEphemeralPublic);
        assertArrayEquals(new byte[0], noise.decryptAndHash(initiatorTag), "empty handshake payload");

        var responderEphemeralPublic = HybridCrypto.uncompressed((ECPublicKey) responderEphemeral.getPublic());
        noise.mixHash(responderEphemeralPublic);
        noise.mixKey(responderEphemeralPublic);
        noise.mixKey(HybridCrypto.ecdh(responderEphemeral.getPrivate(), initiatorEphemeralKey)); // ee
        noise.mixKey(HybridCrypto.ecdh(responderEphemeral.getPrivate(), (ECPublicKey) identity.getPublic())); // se
        var responderTag = noise.encryptAndHash(new byte[0]);
        var message2 = Arrays.copyOf(responderEphemeralPublic, responderEphemeralPublic.length + responderTag.length);
        System.arraycopy(responderTag, 0, message2, responderEphemeralPublic.length, responderTag.length);

        // Responder mirrors the initiator's key mapping (write/read swapped).
        var responderKeys = noise.trafficKeys();
        var responderCrypter = new HybridTunnelCrypter(responderKeys[1], responderKeys[0]);

        // Initiator: process message 2 and obtain its cipher.
        var initiatorCrypter = initiator.processResponse(message2);

        // Client -> phone, then phone -> client, across two frames each to exercise the counters.
        var request = "getAssertion".getBytes(UTF_8);
        assertArrayEquals(request, responderCrypter.decrypt(initiatorCrypter.encrypt(request)));
        var second = "again".getBytes(UTF_8);
        assertArrayEquals(second, responderCrypter.decrypt(initiatorCrypter.encrypt(second)));

        var response = "assertion-response".getBytes(UTF_8);
        assertArrayEquals(response, initiatorCrypter.decrypt(responderCrypter.encrypt(response)));
    }

    @Test
    @DisplayName("tunnel padding hides length and round-trips at chunk boundaries")
    void paddingRoundTrips() {
        var keyA = new byte[32];
        var keyB = new byte[32];
        for (var i = 0; i < 32; i++) {
            keyA[i] = (byte) (i + 1);
            keyB[i] = (byte) (200 - i);
        }
        var writer = new HybridTunnelCrypter(keyA, keyB);
        var reader = new HybridTunnelCrypter(keyB, keyA);
        for (var length = 0; length <= 70; length++) {
            var message = new byte[length];
            for (var i = 0; i < length; i++) {
                message[i] = (byte) (i * 13 + 5);
            }
            var ciphertext = writer.encrypt(message);
            // 32-byte length hiding plus the 16-byte GCM tag.
            assertEquals(0, (ciphertext.length - 16) % 32, "length " + length);
            assertArrayEquals(message, reader.decrypt(ciphertext), "length " + length);
        }
    }
}
