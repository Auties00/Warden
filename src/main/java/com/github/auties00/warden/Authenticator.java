package com.github.auties00.warden;

import java.util.Objects;

/**
 * An authenticator Warden can drive, as listed by {@link WardenAuthenticator#getAuthenticators()} and targeted
 * by {@link WardenAuthenticator#getAssertion(PasskeyRequest, Authenticator)}.
 *
 * <p>The set a platform returns is whatever it can surface: connected security keys on Linux, the built-in
 * platform authenticator where the OS has one, and, on Windows 11 24H2+, every authenticator the system knows.
 * Some entries are <em>synthetic</em>, for example a single entry standing for the operating system's own
 * prompt, so {@link WardenAuthenticator#getAuthenticators()} always returns something usable.
 *
 * <p>Obtain instances from {@link WardenAuthenticator#getAuthenticators()} and pass them back unchanged; the
 * {@link #handle()} is an opaque, backend-specific token (a device path, an OS authenticator id, or a marker),
 * not something to construct or parse yourself.
 *
 * @param name   a human-readable name for the authenticator; never {@code null}
 * @param handle the opaque, backend-specific token used to target it; never {@code null}
 */
public record Authenticator(String name, String handle) {
    /**
     * Validates that both components are present.
     *
     * @throws NullPointerException if {@code name} or {@code handle} is {@code null}
     */
    public Authenticator {
        Objects.requireNonNull(name, "name must not be null");
        Objects.requireNonNull(handle, "handle must not be null");
    }
}
