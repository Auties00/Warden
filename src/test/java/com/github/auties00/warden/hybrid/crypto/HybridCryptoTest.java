package com.github.auties00.warden.hybrid.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies {@link HybridCrypto}'s primitives against known-answer vectors (RFC 5869 HKDF) and self-consistency
 * (ECDH symmetry, GCM and point-encoding round-trips). Lives in {@code internal} for package-private access.
 */
class HybridCryptoTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    @DisplayName("HKDF-SHA256 matches RFC 5869 test case 1")
    void hkdfCase1() {
        var ikm = HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        var salt = HEX.parseHex("000102030405060708090a0b0c");
        var info = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9");
        var expected = HEX.parseHex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        assertArrayEquals(expected, HybridCrypto.hkdf(salt, ikm, info, 42));
    }

    @Test
    @DisplayName("HKDF-SHA256 matches RFC 5869 test case 3 (empty salt and info)")
    void hkdfCase3() {
        var ikm = HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        var expected = HEX.parseHex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
        assertArrayEquals(expected, HybridCrypto.hkdf(new byte[0], ikm, new byte[0], 42));
    }

    @Test
    @DisplayName("derive is deterministic, mixes the type, and honours the length")
    void derive() {
        var secret = new byte[HybridCrypto.QR_SECRET_SIZE];
        var nonce = new byte[HybridCrypto.NONCE_SIZE];
        var eid = HybridCrypto.derive(secret, nonce, HybridCrypto.DerivedValueType.EID_KEY, HybridCrypto.EID_KEY_SIZE);
        var psk = HybridCrypto.derive(secret, nonce, HybridCrypto.DerivedValueType.PSK, HybridCrypto.PSK_SIZE);
        assertEquals(HybridCrypto.EID_KEY_SIZE, eid.length);
        assertEquals(HybridCrypto.PSK_SIZE, psk.length);
        assertArrayEquals(eid, HybridCrypto.derive(secret, nonce, HybridCrypto.DerivedValueType.EID_KEY, HybridCrypto.EID_KEY_SIZE));
        // The type selector changes the output.
        assertTrue(Arrays.compare(eid, 0, 32, psk, 0, 32) != 0);
    }

    @Test
    @DisplayName("compress and uncompressed agree on X and use the right prefixes")
    void pointEncoding() {
        var key = (ECPublicKey) HybridCrypto.generateIdentityKey().getPublic();
        var compressed = HybridCrypto.compress(key);
        var uncompressed = HybridCrypto.uncompressed(key);
        assertEquals(HybridCrypto.COMPRESSED_PUBLIC_KEY_SIZE, compressed.length);
        assertEquals(HybridCrypto.UNCOMPRESSED_PUBLIC_KEY_SIZE, uncompressed.length);
        assertTrue(compressed[0] == 0x02 || compressed[0] == 0x03);
        assertEquals(0x04, uncompressed[0]);
        // The compressed prefix reflects Y's parity, and X is shared.
        var yIsOdd = key.getW().getAffineY().testBit(0);
        assertEquals(yIsOdd ? 0x03 : 0x02, compressed[0] & 0xFF);
        assertArrayEquals(Arrays.copyOfRange(compressed, 1, 33),
                Arrays.copyOfRange(uncompressed, 1, 33));
    }

    @Test
    @DisplayName("ECDH over P-256 is symmetric and 32 bytes")
    void ecdhSymmetry() {
        var a = HybridCrypto.generateIdentityKey();
        var b = HybridCrypto.generateIdentityKey();
        var ab = HybridCrypto.ecdh(a.getPrivate(), (ECPublicKey) b.getPublic());
        var ba = HybridCrypto.ecdh(b.getPrivate(), (ECPublicKey) a.getPublic());
        assertEquals(32, ab.length);
        assertArrayEquals(ab, ba);
    }

    @Test
    @DisplayName("AES-256-GCM seal/open round-trips with additional data")
    void gcmRoundTrip() {
        var key = HybridCrypto.hkdf(new byte[0], new byte[]{1, 2, 3}, new byte[0], 32);
        var nonce = new byte[12];
        var plaintext = "hybrid transport".getBytes(StandardCharsets.UTF_8);
        var aad = new byte[]{4, 5, 6};
        var sealed = HybridCrypto.seal(key, nonce, plaintext, aad);
        assertArrayEquals(plaintext, HybridCrypto.open(key, nonce, sealed, aad));
    }

    @Test
    @DisplayName("fixedLength left-pads and strips the sign byte")
    void fixedLength() {
        assertArrayEquals(new byte[]{0, 0, 5}, HybridCrypto.fixedLength(BigInteger.valueOf(5), 3));
        // 0xFF would be a negative two's-complement byte, so BigInteger adds a sign byte that must be stripped.
        assertArrayEquals(new byte[]{(byte) 0xFF}, HybridCrypto.fixedLength(BigInteger.valueOf(255), 1));
    }
}
