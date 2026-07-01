package com.github.auties00.warden;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises {@link PasskeyRequest}: its validation, defensive copying, the convenience constructor's defaults,
 * and the WebAuthn JSON serialisation. All of this is deterministic and touches no native code.
 */
class PasskeyRequestTest {
    private static byte[] challenge() {
        return new byte[]{1, 2, 3};
    }

    @Nested
    @DisplayName("validation")
    class Validation {
        @Test
        @DisplayName("rejects null required components")
        void rejectsNull() {
            assertThrows(NullPointerException.class,
                    () -> new PasskeyRequest(null, challenge(), "https://example.com"));
            assertThrows(NullPointerException.class,
                    () -> new PasskeyRequest("example.com", null, "https://example.com"));
            assertThrows(NullPointerException.class,
                    () -> new PasskeyRequest("example.com", challenge(), (String) null));
            assertThrows(NullPointerException.class,
                    () -> new PasskeyRequest("example.com", challenge(), new byte[0][], null,
                            Duration.ofMinutes(1), null, "https://example.com"));
        }

        @Test
        @DisplayName("rejects blank relying party and origin, empty challenge, non-positive timeout")
        void rejectsIllegalArguments() {
            assertThrows(IllegalArgumentException.class,
                    () -> new PasskeyRequest("  ", challenge(), "https://example.com"));
            assertThrows(IllegalArgumentException.class,
                    () -> new PasskeyRequest("example.com", challenge(), "  "));
            assertThrows(IllegalArgumentException.class,
                    () -> new PasskeyRequest("example.com", new byte[0], "https://example.com"));
            assertThrows(IllegalArgumentException.class,
                    () -> new PasskeyRequest("example.com", challenge(), new byte[0][],
                            UserVerification.PREFERRED, Duration.ZERO, null, "https://example.com"));
            assertThrows(IllegalArgumentException.class,
                    () -> new PasskeyRequest("example.com", challenge(), new byte[0][],
                            UserVerification.PREFERRED, Duration.ofSeconds(-1), null, "https://example.com"));
        }

        @Test
        @DisplayName("rejects a null allow-list entry")
        void rejectsNullAllowListEntry() {
            var ids = new byte[][]{{1}, null};
            assertThrows(NullPointerException.class,
                    () -> new PasskeyRequest("example.com", challenge(), ids, UserVerification.PREFERRED,
                            Duration.ofMinutes(1), null, "https://example.com"));
        }
    }

    @Nested
    @DisplayName("convenience constructor")
    class Convenience {
        @Test
        @DisplayName("fills discoverable defaults")
        void defaults() {
            var request = new PasskeyRequest("example.com", challenge(), "https://example.com");
            assertEquals(0, request.allowedCredentialIds().length);
            assertEquals(UserVerification.PREFERRED, request.userVerification());
            assertEquals(PasskeyRequest.DEFAULT_TIMEOUT, request.timeout());
            assertEquals(null, request.prfEvalFirst());
        }
    }

    @Nested
    @DisplayName("immutability")
    class Immutability {
        @Test
        @DisplayName("copies the challenge on construction and on access")
        void copiesChallenge() {
            var input = challenge();
            var request = new PasskeyRequest("example.com", input, "https://example.com");
            input[0] = 99;
            assertArrayEquals(new byte[]{1, 2, 3}, request.challenge());
            assertNotSame(request.challenge(), request.challenge());
        }

        @Test
        @DisplayName("deep-copies the allow list on construction and on access")
        void copiesAllowList() {
            var ids = new byte[][]{{10, 11}};
            var request = new PasskeyRequest("example.com", challenge(), ids, UserVerification.REQUIRED,
                    Duration.ofMinutes(1), null, "https://example.com");
            ids[0][0] = 99;
            assertArrayEquals(new byte[]{10, 11}, request.allowedCredentialIds()[0]);
            assertNotSame(request.allowedCredentialIds(), request.allowedCredentialIds());
            assertNotSame(request.allowedCredentialIds()[0], request.allowedCredentialIds()[0]);
        }
    }

    @Nested
    @DisplayName("toWebAuthnGetJson")
    class Json {
        @Test
        @DisplayName("serialises a discoverable request with no allow list or extensions")
        void discoverable() {
            var json = new PasskeyRequest("example.com", challenge(), "https://example.com").toWebAuthnGetJson();
            assertEquals("{\"publicKey\":{\"challenge\":\"AQID\",\"rpId\":\"example.com\","
                    + "\"userVerification\":\"preferred\",\"timeout\":120000}}", json);
        }

        @Test
        @DisplayName("serialises the allow list, user verification, timeout, and PRF")
        void full() {
            var request = new PasskeyRequest("example.com", challenge(),
                    new byte[][]{{10}, {11, 12}}, UserVerification.REQUIRED, Duration.ofSeconds(30),
                    new byte[]{9, 9}, "https://example.com");
            var json = request.toWebAuthnGetJson();
            assertTrue(json.contains("\"userVerification\":\"required\""), json);
            assertTrue(json.contains("\"timeout\":30000"), json);
            assertTrue(json.contains("\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"Cg\"},"
                    + "{\"type\":\"public-key\",\"id\":\"Cww\"}]"), json);
            assertTrue(json.contains("\"extensions\":{\"prf\":{\"eval\":{\"first\":\"CQk\"}}}"), json);
        }

        @Test
        @DisplayName("escapes the relying-party id")
        void escapesRpId() {
            var json = new PasskeyRequest("ex\"ample", challenge(), "https://example.com").toWebAuthnGetJson();
            assertTrue(json.contains("\"rpId\":\"ex\\\"ample\""), json);
        }
    }

    @Test
    @DisplayName("toString omits the challenge and PRF bytes")
    void toStringHidesSecrets() {
        var request = new PasskeyRequest("example.com", challenge(),
                new byte[0][], UserVerification.PREFERRED, Duration.ofMinutes(2),
                new byte[]{7, 7, 7}, "https://example.com");
        var text = request.toString();
        assertTrue(text.contains("relyingPartyId=example.com"), text);
        assertTrue(text.contains("challenge=3 bytes"), text);
        assertTrue(text.contains("prf=true"), text);
        assertFalse(text.contains("[7, 7, 7]"), text);
    }
}
