/**
 * Warden: a tiny, dependency-free, cross-platform library that runs the operating system's native
 * passkey (WebAuthn) assertion ceremony from Java, through the OS's own picker, a chosen authenticator, or a
 * nearby device over the cross-device hybrid transport.
 *
 * <p>The whole public surface lives in {@link com.github.auties00.warden} and its exceptions in
 * {@code com.github.auties00.warden.exception}; the platform backends and the jextract-generated native
 * bindings are encapsulated in unexported packages. The module's dependencies are {@code java.base},
 * {@code java.logging} (the default {@link System.Logger} backend), and {@code java.net.http} (the hybrid
 * transport's tunnel WebSocket).
 *
 * <p>Because the backends issue restricted Foreign Function and Memory calls into the platform credential
 * service ({@code webauthn.dll} on Windows, AuthenticationServices on macOS, {@code libfido2} on Linux), an
 * application that runs Warden as a named module should grant it native access:
 * {@snippet lang = "shell":
 * java --enable-native-access=com.github.auties00.warden ...
 * }
 */
module com.github.auties00.warden {
    requires java.logging;
    requires java.net.http;

    exports com.github.auties00.warden;
    exports com.github.auties00.warden.exception;
}
