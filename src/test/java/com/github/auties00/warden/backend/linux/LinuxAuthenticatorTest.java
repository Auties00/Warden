package com.github.auties00.warden.backend.linux;

import com.github.auties00.warden.Authenticator;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.UserVerification;
import com.github.auties00.warden.backend.linux.bindings.Fido2;
import com.github.auties00.warden.exception.PasskeyCancelledException;
import com.github.auties00.warden.exception.PasskeyConstraintException;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNoCredentialException;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.security.MessageDigest;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests the pure decision logic {@link LinuxAuthenticator} layers over {@code libfido2}. {@link #prfSaltMatchesSpec()}
 * touches no binding and runs everywhere; the mapping tests reference the {@link Fido2} constants, which force the
 * eager {@code libfido2} load, so they run only on Linux (the CI Linux job installs {@code libfido2-1}).
 */
class LinuxAuthenticatorTest {
    @Test
    @DisplayName("the PRF salt is SHA-256(\"WebAuthn PRF\" || 0x00 || input)")
    void prfSaltMatchesSpec() throws Exception {
        var input = "prf-evaluation-input".getBytes(UTF_8);
        var digest = MessageDigest.getInstance("SHA-256");
        digest.update("WebAuthn PRF".getBytes(UTF_8));
        digest.update((byte) 0x00);
        digest.update(input);

        var salt = LinuxAuthenticator.prfSalt(input);
        assertEquals(32, salt.length);
        assertArrayEquals(digest.digest(), salt);
        assertArrayEquals(salt, LinuxAuthenticator.prfSalt(input)); // deterministic
    }

    @Test
    @DisplayName("user-verification preference maps onto the matching fido_opt_t")
    @EnabledOnOs(OS.LINUX)
    void userVerificationMapsToFidoOpt() {
        assertEquals(Fido2.FIDO_OPT_TRUE(), LinuxAuthenticator.userVerification(UserVerification.REQUIRED));
        assertEquals(Fido2.FIDO_OPT_OMIT(), LinuxAuthenticator.userVerification(UserVerification.PREFERRED));
        assertEquals(Fido2.FIDO_OPT_FALSE(), LinuxAuthenticator.userVerification(UserVerification.DISCOURAGED));
    }

    @Test
    @DisplayName("a failed-assertion status maps onto the matching PasskeyException")
    @EnabledOnOs(OS.LINUX)
    void assertionErrorMapsStatuses() {
        assertInstanceOf(PasskeyCancelledException.class,
                LinuxAuthenticator.assertionError(Fido2.FIDO_ERR_OPERATION_DENIED()));
        assertInstanceOf(PasskeyCancelledException.class,
                LinuxAuthenticator.assertionError(Fido2.FIDO_ERR_KEEPALIVE_CANCEL()));
        assertInstanceOf(PasskeyTimedOutException.class,
                LinuxAuthenticator.assertionError(Fido2.FIDO_ERR_USER_ACTION_TIMEOUT()));
        assertInstanceOf(PasskeyTimedOutException.class,
                LinuxAuthenticator.assertionError(Fido2.FIDO_ERR_ACTION_TIMEOUT()));
        assertInstanceOf(PasskeyNoCredentialException.class,
                LinuxAuthenticator.assertionError(Fido2.FIDO_ERR_NO_CREDENTIALS()));
        assertInstanceOf(PasskeyConstraintException.class,
                LinuxAuthenticator.assertionError(Fido2.FIDO_ERR_PIN_BLOCKED()));
        assertInstanceOf(PasskeyConstraintException.class,
                LinuxAuthenticator.assertionError(Fido2.FIDO_ERR_UV_BLOCKED()));
        // An unmapped status (0x01 = FIDO_ERR_INVALID_COMMAND) falls through to the generic failure.
        assertInstanceOf(PasskeyFailedException.class, LinuxAuthenticator.assertionError(0x01));
    }

    @Test
    @DisplayName("the backend constructs and initialises libfido2")
    @EnabledOnOs(OS.LINUX)
    void constructsOverLibfido2() {
        assertDoesNotThrow(LinuxAuthenticator::new);
    }

    @Test
    @DisplayName("enumerating returns the connected keys (empty when none) and never returns null")
    @EnabledOnOs(OS.LINUX)
    void getAuthenticatorsReturnsList() throws PasskeyException {
        assertNotNull(new LinuxAuthenticator().getAuthenticators());
    }

    @Test
    @DisplayName("asserting against a device path that does not exist fails fast, before any user gesture")
    @EnabledOnOs(OS.LINUX)
    void assertingAgainstMissingDeviceThrows() throws PasskeyException {
        var authenticator = new LinuxAuthenticator();
        var request = new PasskeyRequest("example.com", new byte[]{1, 2, 3, 4}, "https://example.com");
        var missing = new Authenticator("nonexistent", "/nonexistent/warden-test-device");
        assertThrows(PasskeyException.class, () -> authenticator.getAssertion(request, missing));
    }
}
