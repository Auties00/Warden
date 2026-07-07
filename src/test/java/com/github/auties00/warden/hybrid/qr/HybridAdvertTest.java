package com.github.auties00.warden.hybrid.qr;
import com.github.auties00.warden.hybrid.crypto.HybridCrypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies {@link HybridAdvert}: the {@code AES-256-ECB + HMAC} advert round-trips and rejects tampering, the
 * assigned/derived tunnel domains resolve, and the connect URL is well formed.
 */
class HybridAdvertTest {
    private static byte[] eidKey() {
        var key = new byte[HybridCrypto.EID_KEY_SIZE];
        for (var i = 0; i < key.length; i++) {
            key[i] = (byte) (i * 3 + 7);
        }
        return key;
    }

    @Test
    @DisplayName("advert encrypt/decrypt round-trips the domain, routing id, and nonce")
    void advertRoundTrip() {
        var routingId = new byte[]{0x11, 0x22, 0x33};
        var nonce = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
        var advert = HybridAdvert.encrypt(eidKey(), 1, routingId, nonce);
        assertEquals(HybridCrypto.ADVERT_SIZE, advert.length);

        var decrypted = HybridAdvert.decrypt(eidKey(), advert);
        assertEquals(1, decrypted.tunnelDomain());
        assertArrayEquals(routingId, decrypted.routingId());
        assertArrayEquals(nonce, decrypted.nonce());
    }

    @Test
    @DisplayName("a tampered tag fails authentication")
    void tamperFails() {
        var advert = HybridAdvert.encrypt(eidKey(), 0, new byte[3], new byte[10]);
        advert[16] ^= 0x01;
        assertThrows(IllegalArgumentException.class, () -> HybridAdvert.decrypt(eidKey(), advert));
    }

    @Test
    @DisplayName("assigned domains resolve and reserved ones are rejected")
    void assignedDomains() {
        assertEquals("cable.ua5v.com", HybridAdvert.decodeDomain(0));
        assertEquals("cable.auth.com", HybridAdvert.decodeDomain(1));
        assertThrows(IllegalArgumentException.class, () -> HybridAdvert.decodeDomain(2));
    }

    @Test
    @DisplayName("a derived domain is well formed and deterministic")
    void derivedDomain() {
        var host = HybridAdvert.decodeDomain(256);
        assertTrue(host.matches("cable\\.[a-z2-7]*\\.(com|org|net|info)"), host);
        assertEquals(host, HybridAdvert.decodeDomain(256));
    }

    @Test
    @DisplayName("the EID key is 64 bytes")
    void eidKeyLength() {
        assertEquals(HybridCrypto.EID_KEY_SIZE, HybridAdvert.eidKey(new byte[HybridCrypto.QR_SECRET_SIZE]).length);
    }

    @Test
    @DisplayName("the connect URL carries uppercase-hex routing and tunnel ids")
    void connectUrl() {
        var url = HybridAdvert.connectUrl(0, new byte[]{(byte) 0xAB, (byte) 0xCD, (byte) 0xEF}, new byte[16]);
        assertTrue(url.startsWith("wss://cable.ua5v.com/cable/connect/ABCDEF/"), url);
        assertTrue(url.endsWith("/00000000000000000000000000000000"), url);
    }
}
