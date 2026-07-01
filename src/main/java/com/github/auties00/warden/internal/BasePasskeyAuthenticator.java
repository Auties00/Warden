package com.github.auties00.warden.internal;

import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.PasskeyException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.WardenAuthenticator;

import java.util.Objects;

/**
 * Shared base for every platform {@link WardenAuthenticator}. It holds the backing {@link Platform}, performs
 * the request null-check, and builds the WebAuthn {@code clientDataJSON} once, leaving each backend to drive
 * only its own native ceremony.
 *
 * <p>A subclass supplies {@link #assertWith(PasskeyRequest, byte[])}, which receives the validated request and
 * the already-built {@code clientDataJSON} and returns the produced {@link PasskeyAssertion}.
 */
abstract class BasePasskeyAuthenticator implements WardenAuthenticator {
    /**
     * The operating-system family this authenticator drives.
     */
    private final Platform platform;

    /**
     * Constructs a base authenticator for the given platform.
     *
     * @param platform the backing platform; never {@code null}
     */
    BasePasskeyAuthenticator(Platform platform) {
        this.platform = platform;
    }

    @Override
    public final Platform platform() {
        return platform;
    }

    @Override
    public final PasskeyAssertion getAssertion(PasskeyRequest request, long nativeWindowHandle)
            throws PasskeyException {
        Objects.requireNonNull(request, "request must not be null");
        var clientDataJson = ClientData.build(request.challenge(), request.origin());
        return assertWith(request, clientDataJson, nativeWindowHandle);
    }

    /**
     * Runs the native ceremony for the validated request and built {@code clientDataJSON}.
     *
     * @param request            the validated request
     * @param clientDataJson     the {@code clientDataJSON} the assertion must sign over
     * @param nativeWindowHandle the parent window handle to anchor the prompt to, or {@code 0} for none
     * @return the produced assertion; never {@code null}
     * @throws PasskeyException if the ceremony does not produce an assertion
     */
    abstract PasskeyAssertion assertWith(PasskeyRequest request, byte[] clientDataJson, long nativeWindowHandle)
            throws PasskeyException;
}
