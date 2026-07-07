package com.github.auties00.warden.backend;
import com.github.auties00.warden.backend.linux.LinuxAuthenticator;
import com.github.auties00.warden.backend.macos.MacosAuthenticator;
import com.github.auties00.warden.backend.windows.WindowsAuthenticator;

import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.util.Log;
import com.github.auties00.warden.WardenAuthenticator;

import java.lang.System.Logger.Level;
import java.util.Locale;

/**
 * Selects the {@link WardenAuthenticator} implementation for the running platform. This is the single entry
 * point the public {@code WardenAuthenticator.create()} factory delegates to.
 *
 * <p>A native backend is chosen on Windows, macOS and Linux. Every other platform is rejected with an
 * {@link UnsupportedOperationException}, because a passkey ceremony requires a platform credential service
 * Warden has no binding for: there is no portable fallback the way there is for a connectivity probe.
 *
 * <p>Only the chosen backend class is referenced from its branch, so a backend that links against another
 * platform's system library is never loaded on the wrong operating system.
 */
public final class AuthenticatorBackends {
    private static final System.Logger LOG = Log.get(AuthenticatorBackends.class);

    /**
     * Prevents instantiation of this static factory.
     */
    private AuthenticatorBackends() {
        throw new AssertionError("No instances");
    }

    /**
     * Returns an authenticator appropriate for the current platform.
     *
     * @return a new authenticator; never {@code null}
     * @throws UnsupportedOperationException if the host platform has no supported native passkey service
     * @throws PasskeyException              if the native backend cannot be initialised
     */
    public static WardenAuthenticator systemDefault() throws PasskeyException {
        var os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            LOG.log(Level.DEBUG, () -> "Selected Windows backend for os.name=" + os);
            return new WindowsAuthenticator();
        }
        if (os.contains("mac") || os.contains("darwin")) {
            LOG.log(Level.DEBUG, () -> "Selected macOS backend for os.name=" + os);
            return new MacosAuthenticator();
        }
        if (os.contains("nux") || os.contains("nix")) {
            LOG.log(Level.DEBUG, () -> "Selected Linux backend for os.name=" + os);
            return new LinuxAuthenticator();
        }
        throw new UnsupportedOperationException("No native passkey service is available on " + os);
    }

    /**
     * Returns whether the host platform family has a native passkey backend.
     *
     * @return {@code true} on Windows, macOS and Linux; {@code false} elsewhere
     */
    public static boolean isSupported() {
        var os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("win")
                || os.contains("mac") || os.contains("darwin")
                || os.contains("nux") || os.contains("nix");
    }

    /**
     * Returns whether the host platform requires an application entitlement for the assertion path.
     *
     * @return {@code true} on macOS, whose AuthenticationServices assertion needs an associated-domains
     *         entitlement; {@code false} on Windows, Linux, and unsupported platforms
     */
    public static boolean isEntitlementRequired() {
        var os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("mac") || os.contains("darwin");
    }
}
