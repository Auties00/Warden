package com.github.auties00.warden;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Smoke checks of the public {@link WardenAuthenticator} surface that hold on any host without triggering an
 * interactive ceremony.
 */
class WardenApiTest {
    @Test
    @DisplayName("UserVerification exposes its WebAuthn wire tokens")
    void userVerificationWireValues() {
        assertEquals("required", UserVerification.REQUIRED.wireValue());
        assertEquals("preferred", UserVerification.PREFERRED.wireValue());
        assertEquals("discouraged", UserVerification.DISCOURAGED.wireValue());
    }

    @Test
    @DisplayName("getAssertion rejects a null request before touching native code")
    void getAssertionRejectsNull() {
        assumeTrue(WardenAuthenticator.isSupported(), "no native passkey backend on this platform");
        var authenticator = createOrSkip();
        assertThrows(NullPointerException.class,
                () -> authenticator.getAssertion(null, WardenAuthenticator.NO_WINDOW));
    }

    /**
     * Creates an authenticator, skipping the test (rather than failing) if the native backend cannot be
     * initialised on this host.
     */
    private static WardenAuthenticator createOrSkip() {
        try {
            return WardenAuthenticator.create();
        } catch (PasskeyException unavailable) {
            return Assumptions.abort("native passkey backend unavailable: " + unavailable.getMessage());
        }
    }
}
