/**
 * Warden: a tiny, dependency-free, cross-platform library that runs the operating system's native
 * passkey (WebAuthn) assertion ceremony from Java.
 *
 * <p>The whole public surface lives in {@link com.github.auties00.warden}; the platform backends and the
 * jextract-generated native bindings are encapsulated in unexported internal packages. The module has no
 * dependencies beyond {@code java.base}.
 *
 * <p>Because the backends issue restricted Foreign Function and Memory calls into the platform credential
 * service ({@code webauthn.dll} on Windows, AuthenticationServices on macOS, {@code libfido2} on Linux), an
 * application that runs Warden as a named module should grant it native access:
 * {@snippet lang = "shell":
 * java --enable-native-access=com.github.auties00.warden ...
 * }
 */
module com.github.auties00.warden {
    exports com.github.auties00.warden;
}
