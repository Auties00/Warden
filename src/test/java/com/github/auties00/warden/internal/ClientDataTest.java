package com.github.auties00.warden.internal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that {@link ClientData} produces the canonical WebAuthn {@code clientDataJSON} and hashes it. Lives
 * in the {@code internal} package so it can reach the package-private helper directly.
 */
class ClientDataTest {
    @Test
    @DisplayName("builds the canonical webauthn.get clientDataJSON")
    void buildsCanonicalJson() {
        var json = new String(ClientData.build(new byte[]{1, 2, 3}, "https://example.com"), StandardCharsets.UTF_8);
        assertEquals("{\"type\":\"webauthn.get\",\"challenge\":\"AQID\","
                + "\"origin\":\"https://example.com\",\"crossOrigin\":false}", json);
    }

    @Test
    @DisplayName("escapes characters in the origin")
    void escapesOrigin() {
        var json = new String(ClientData.build(new byte[]{1}, "https://a\"b\\c"), StandardCharsets.UTF_8);
        assertTrue(json.contains("\"origin\":\"https://a\\\"b\\\\c\""), json);
    }

    @Test
    @DisplayName("sha256 returns a 32-byte digest")
    void sha256Length() {
        assertEquals(32, ClientData.sha256(new byte[]{1, 2, 3}).length);
    }
}
