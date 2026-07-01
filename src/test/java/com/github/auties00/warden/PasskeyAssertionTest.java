package com.github.auties00.warden;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises {@link PasskeyAssertion}: required-component validation, defensive copying, and the optional
 * user-handle and PRF components.
 */
class PasskeyAssertionTest {
    @Test
    @DisplayName("rejects null required components")
    void rejectsNullRequired() {
        assertThrows(NullPointerException.class,
                () -> new PasskeyAssertion(null, new byte[1], new byte[1], new byte[1], null, null));
        assertThrows(NullPointerException.class,
                () -> new PasskeyAssertion(new byte[1], null, new byte[1], new byte[1], null, null));
        assertThrows(NullPointerException.class,
                () -> new PasskeyAssertion(new byte[1], new byte[1], null, new byte[1], null, null));
        assertThrows(NullPointerException.class,
                () -> new PasskeyAssertion(new byte[1], new byte[1], new byte[1], null, null, null));
    }

    @Test
    @DisplayName("allows null user handle and PRF output")
    void allowsNullOptional() {
        var assertion = new PasskeyAssertion(new byte[]{1}, new byte[]{2}, new byte[]{3}, new byte[]{4}, null, null);
        assertNull(assertion.userHandle());
        assertNull(assertion.prfOutput());
    }

    @Test
    @DisplayName("copies every component on construction and on access")
    void copiesComponents() {
        var credentialId = new byte[]{1};
        var assertion = new PasskeyAssertion(credentialId, new byte[]{2}, new byte[]{3}, new byte[]{4},
                new byte[]{5}, new byte[]{6});
        credentialId[0] = 99;
        assertArrayEquals(new byte[]{1}, assertion.credentialId());
        assertNotSame(assertion.credentialId(), assertion.credentialId());
        assertNotSame(assertion.signature(), assertion.signature());
        assertArrayEquals(new byte[]{5}, assertion.userHandle());
        assertArrayEquals(new byte[]{6}, assertion.prfOutput());
    }

    @Test
    @DisplayName("toString omits the secret bytes")
    void toStringHidesSecrets() {
        var assertion = new PasskeyAssertion(new byte[]{1}, new byte[]{2, 2}, new byte[]{3}, new byte[]{4},
                null, null);
        var text = assertion.toString();
        assertTrue(text.contains("authenticatorData=2 bytes"), text);
        assertTrue(text.contains("userHandle=none"), text);
        assertFalse(text.contains("[2, 2]"), text);
    }
}
