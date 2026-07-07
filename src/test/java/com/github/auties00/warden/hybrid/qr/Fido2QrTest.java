package com.github.auties00.warden.hybrid.qr;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the {@code FIDO:/} QR codec in {@link Fido2Qr}: the digit chunking against hand-computed vectors, a
 * round-trip over every trailing-chunk width, and the CBOR structure of a get-assertion payload.
 */
class Fido2QrTest {
    @Test
    @DisplayName("digit encoding matches hand-computed chunk vectors")
    void encodesKnownChunks() {
        // 1 byte -> 3 digits, little-endian.
        assertEquals("FIDO:/001", Fido2Qr.encodeDigits(new byte[]{1}));
        assertEquals("FIDO:/255", Fido2Qr.encodeDigits(new byte[]{(byte) 0xFF}));
        // 2 bytes {0x00, 0x01} little-endian = 256 -> 5 digits.
        assertEquals("FIDO:/00256", Fido2Qr.encodeDigits(new byte[]{0, 1}));
        // A full 7-byte chunk of 0xFF is 2^56 - 1 -> 17 digits.
        assertEquals("FIDO:/72057594037927935",
                Fido2Qr.encodeDigits(new byte[]{-1, -1, -1, -1, -1, -1, -1}));
    }

    @Test
    @DisplayName("encode/decode round-trips across every trailing-chunk width")
    void roundTripsAllWidths() {
        for (var length = 0; length <= 24; length++) {
            var data = new byte[length];
            for (var i = 0; i < length; i++) {
                data[i] = (byte) (i * 37 + 11);
            }
            var encoded = Fido2Qr.encodeDigits(data);
            assertTrue(encoded.startsWith("FIDO:/"), encoded);
            assertTrue(encoded.substring(6).chars().allMatch(Character::isDigit), encoded);
            assertArrayEquals(data, QrDigits.decode(encoded), "length " + length);
        }
    }

    @Test
    @DisplayName("a get-assertion QR decodes to the expected CBOR map")
    void buildsGetAssertionCbor() {
        var publicKey = new byte[33];
        publicKey[0] = 0x02;
        var secret = new byte[16];
        for (var i = 0; i < secret.length; i++) {
            secret[i] = (byte) (i + 1);
        }

        var qr = Fido2Qr.buildGetAssertionQr(publicKey, secret, 3, 1_700_000_000L, false);
        var payload = Fido2QrPayload.decode(QrDigits.decode(qr));

        assertArrayEquals(publicKey, payload.publicKey());
        assertArrayEquals(secret, payload.secret());
        assertEquals(3, payload.knownDomains());
        assertEquals(1_700_000_000L, payload.timestampSeconds());
        assertFalse(payload.supportsLinking());
        assertEquals("ga", payload.requestType());
    }
}
