package com.github.auties00.warden;
import com.github.auties00.warden.exception.PasskeyException;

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
    @DisplayName("assertion methods reject a null request before touching native code")
    void assertionMethodsRejectNullRequest() {
        assumeTrue(WardenAuthenticator.isSupported(), "no native passkey backend on this platform");
        var authenticator = createOrSkip();
        var target = new Authenticator("name", "handle");
        assertThrows(NullPointerException.class, () -> authenticator.getAssertion(null));
        assertThrows(NullPointerException.class, () -> authenticator.getAssertion(null, target));
        assertThrows(NullPointerException.class,
                () -> authenticator.getHybridAssertion(null, noopListener()));
    }

    @Test
    @DisplayName("targeted and nearby ceremonies reject a null key/listener before touching native code")
    void rejectNullTargets() {
        assumeTrue(WardenAuthenticator.isSupported(), "no native passkey backend on this platform");
        var authenticator = createOrSkip();
        var request = new PasskeyRequest("example.com", new byte[]{1, 2, 3}, "https://example.com");
        assertThrows(NullPointerException.class, () -> authenticator.getAssertion(request, null));
        assertThrows(NullPointerException.class, () -> authenticator.getHybridAssertion(request, null));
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

    /**
     * A {@link HybridAssertionListener} whose callbacks do nothing.
     */
    private static HybridAssertionListener noopListener() {
        return new HybridAssertionListener() {
            @Override
            public void onQrCode(String fidoUrl) {
            }

            @Override
            public void onDeviceDetected() {
            }

            @Override
            public void onConnecting() {
            }

            @Override
            public void onAssertion(PasskeyAssertion assertion) {
            }

            @Override
            public void onFailure(PasskeyException failure) {
            }
        };
    }
}
