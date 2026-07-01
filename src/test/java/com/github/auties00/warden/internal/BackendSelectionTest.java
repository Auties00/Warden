package com.github.auties00.warden.internal;

import com.github.auties00.warden.PasskeyException;
import com.github.auties00.warden.WardenAuthenticator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Asserts that {@link WardenAuthenticator#create()} selects the backend we expect for the host operating
 * system. This lives in the {@code internal} package so it can reference the package-private backend classes
 * directly instead of matching on class-name strings.
 *
 * <p>Each platform test is gated to the operating system it covers, so on any given host exactly one of them
 * runs. Because {@code create()} resolves the native library eagerly in the backend constructor, an assertion
 * that the expected backend was constructed also proves that the native passkey service actually came up on
 * that platform, which is exactly what the cross-platform CI matrix is there to verify. None of these trigger
 * an interactive ceremony.
 */
class BackendSelectionTest {
    @Test
    @EnabledOnOs(OS.WINDOWS)
    @DisplayName("Windows selects the native webauthn.dll backend")
    void windows() throws PasskeyException {
        var authenticator = WardenAuthenticator.create();
        assertInstanceOf(WindowsPasskeyAuthenticator.class, authenticator);
        assertEquals(WardenAuthenticator.Platform.WINDOWS, authenticator.platform());
    }

    @Test
    @EnabledOnOs(OS.MAC)
    @DisplayName("macOS selects the native AuthenticationServices backend")
    void macos() throws PasskeyException {
        var authenticator = WardenAuthenticator.create();
        assertInstanceOf(MacosPasskeyAuthenticator.class, authenticator);
        assertEquals(WardenAuthenticator.Platform.MACOS, authenticator.platform());
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @DisplayName("Linux selects the native libfido2 backend")
    void linux() throws PasskeyException {
        var authenticator = WardenAuthenticator.create();
        assertInstanceOf(LinuxPasskeyAuthenticator.class, authenticator);
        assertEquals(WardenAuthenticator.Platform.LINUX, authenticator.platform());
    }

    @Test
    @EnabledOnOs({OS.WINDOWS, OS.MAC, OS.LINUX})
    @DisplayName("the supported platforms report support and build a backend")
    void supportedPlatformsBuildABackend() throws PasskeyException {
        assertTrue(WardenAuthenticator.isSupported());
        var authenticator = WardenAuthenticator.create();
        assertInstanceOf(BasePasskeyAuthenticator.class, authenticator);
    }
}
