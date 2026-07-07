# Warden

**Run the operating system's native passkey flow from Java. No browser, no dependencies, one small interface.**

A passkey assertion proves a user still holds a credential the relying party registered, by signing a server
challenge. Warden lets a desktop app get one through whatever the platform already offers: the system's own
passkey picker, a security key over USB or NFC, or a passkey on the user's phone reached over the cross-device
(caBLE) transport. You hand it a challenge; it does the WebAuthn plumbing and hands back exactly what your server
needs to verify: `authenticatorData`, the signature, the credential id, the user handle, and any PRF output.

It's plain Java 25 on the Foreign Function & Memory API, calling the platform credential services directly. There
is nothing to bundle and nothing native to ship.

## Install

```xml
<dependency>
    <groupId>com.github.auties00</groupId>
    <artifactId>warden</artifactId>
    <version>1.1.0</version>
</dependency>
```

```kotlin
implementation("com.github.auties00:warden:1.1.0")
```

### Native access

The backends make restricted FFM calls into the platform credential service. On Java 24+ that prints a warning
unless you grant native access to the module (or the unnamed module on the classpath):

```sh
java --enable-native-access=com.github.auties00.warden -m your.app/...   # modular
java --enable-native-access=ALL-UNNAMED -cp ... YourApp                  # classpath
```

## Quick start

```java
var authenticator = WardenAuthenticator.create();

// rpId, server challenge, origin. Defaults: no allow list, "preferred" verification, a 2-minute timeout.
var request = new PasskeyRequest("example.com", challengeBytes, "https://example.com");

try {
    var assertion = authenticator.getAssertion(request);   // opens the native prompt, blocks until done
    send(assertion.authenticatorData(), assertion.clientDataJson(),
         assertion.signature(), assertion.credentialId(), assertion.userHandle());
} catch (PasskeyException failure) {
    switch (failure) {
        case PasskeyNotAllowedException e  -> {}  // cancelled, timed out, or no usable credential
        case PasskeyConstraintException e  -> {}  // the requested user verification couldn't be met
        case PasskeyFailedException e      -> {}  // a genuine platform failure
        case PasskeyUnavailableException e -> {}  // not available on this platform
    }
}
```

`getAssertion` opens a real OS prompt and blocks until the user finishes or dismisses it, so call it off your UI
thread. `PasskeyException` is a sealed hierarchy, so the `switch` is exhaustive with no `default`. Warden resolves
the parent window itself (the foreground window on Windows, the key window on macOS), so no method takes a window
handle.

Need more control? The full constructor takes an allow list, user verification, timeout, and PRF input:

```java
var request = new PasskeyRequest(
        "example.com", challengeBytes,
        new byte[][] { credentialId },      // allow list, empty for a discoverable request
        UserVerification.REQUIRED,
        Duration.ofMinutes(1),
        prfEvalFirst,                        // or null for no PRF
        "https://example.com");
```

Rather relay the ceremony to a device you control? `PasskeyRequest.toWebAuthnGetJson()` gives you the
`{ "publicKey": ... }` JSON that `navigator.credentials.get` expects.

## What you can call

| Method | What it does |
|--------|--------------|
| `getAssertion(request)` | Opens the OS's own picker across every transport it offers and lets the user choose. |
| `getAuthenticators()` | Lists what the platform can surface: connected security keys, the platform authenticator, or a synthetic entry standing in for the OS prompt. |
| `getAssertion(request, authenticator)` | Asserts against one you picked from `getAuthenticators()`, with no picker of Warden's own. |
| `getHybridAssertion(request, listener)` | Drives a nearby phone over the cross-device transport (QR + Bluetooth), asynchronously, reporting the QR code, progress, and outcome through a listener and returning a cancellable handle. |

Picking a specific authenticator takes no picker of Warden's own:

```java
for (var authenticator : warden.getAuthenticators()) {
    System.out.println(authenticator.name());
}
var assertion = warden.getAssertion(request, chosen);
```

`getAuthenticators()` returns whatever the platform can expose: connected security keys on Linux and macOS, and,
on Windows 11 24H2+, every authenticator the system knows. Where the OS offers no enumeration, you still get a
single **synthetic** entry (the OS prompt on Windows, the platform authenticator on macOS), so the list is never
empty-and-useless and targeting it routes to the right native path. Treat `Authenticator.handle()` as opaque and
pass the record back unchanged.

The nearby-device ceremony is asynchronous; its result arrives through the listener, and the returned handle
cancels it:

```java
var task = authenticator.getHybridAssertion(request, new HybridAssertionListener() {
    public void onQrCode(String fidoUrl)        { renderQrCode(fidoUrl); }
    public void onDeviceDetected()              { }
    public void onConnecting()                  { }
    public void onAssertion(PasskeyAssertion a) { /* success */ }
    public void onFailure(PasskeyException e)   { /* cancelled, timed out, or errored */ }
});
// task.cancel();  // to abort one still in flight
```

## When it fails

Every assertion returns a `PasskeyAssertion` on success or throws one of a **sealed** `PasskeyException`
hierarchy, so you can handle each case exhaustively with a `switch`:

| Exception                     | Meaning                                                                                                                                                                                                                                                                      |
|-------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `PasskeyNotAllowedException`  | The user cancelled, the ceremony timed out, or there was no usable credential. WebAuthn makes these deliberately indistinguishable, so Windows throws this base type; Linux and macOS narrow it to `PasskeyCancelled` / `TimedOut` / `NoCredentialException` where they can. |
| `PasskeyConstraintException`  | The requested user verification couldn't be met, for example `REQUIRED` on a key with no PIN or biometric. `PREFERRED` and `DISCOURAGED` never raise it.                                                                                                                     |
| `PasskeyFailedException`      | A real platform failure: a malformed request, an authenticator or transport error, anything not modelled above.                                                                                                                                                              |
| `PasskeyUnavailableException` | The operation isn't available here. Also thrown by `create()` when the platform service is present but won't come up.                                                                                                                                                        |

## Logging

Warden is silent by default. To trace a ceremony end to end, turn it on programmatically:

```java
WardenAuthenticator.setLoggingLevel(System.Logger.Level.TRACE);
```

or at startup with `-Dwarden.log.level=TRACE` (or `WARDEN_LOG_LEVEL=TRACE`). It logs through
`java.lang.System.Logger`, so SLF4J or Log4j pick it up automatically; on a plain JDK it attaches a compact
console handler. Traces record shapes and lengths, never secret bytes.

## Platform support

Warden picks a native backend for the host, and each drives what its OS can do:

| Operation                                       | Windows (10 1903+)                              | macOS                                             | Linux                         |
|-------------------------------------------------|-------------------------------------------------|---------------------------------------------------|-------------------------------|
| `getAssertion(request)`                         | ✅ `webauthn.dll` picker                         | ⚠️ AuthenticationServices (needs an entitled app) | ❌ no combined picker          |
| `getAuthenticators()` + targeted `getAssertion` | ⚠️ real on 24H2+, else a synthetic prompt entry | ✅ security keys (IOKit CTAP) + a platform entry   | ✅ connected keys (`libfido2`) |
| `getHybridAssertion(...)` (phone over caBLE)    | ✅ WinRT watcher                                 | ✅ CoreBluetooth                                   | ✅ BlueZ over D-Bus            |

Legend: ✅ works · ⚠️ works, with a caveat · ❌ not available, use another entry point.

`WardenAuthenticator.create()` picks the backend and loads its native library eagerly, so a missing service
surfaces right away as a `PasskeyUnavailableException`. `isSupported()` says whether the host has a backend at
all, and `isEntitlementRequired()` whether it needs an app entitlement (only macOS does).

The nearby-device row is Warden's own caBLE v2 implementation, end to end: the QR code, the Noise-tunnelled
WebSocket, the CTAP exchange, and a per-platform Bluetooth scanner that speaks each OS's API directly over FFM
(WinRT `BluetoothLEAdvertisementWatcher`, CoreBluetooth, and BlueZ over `libdbus`), with no third-party
dependency.

### Windows

Drives `webauthn.dll` (`WebAuthNAuthenticatorGetAssertion`) with no attachment restriction, so
`getAssertion(request)` shows the combined system prompt across Windows Hello, a security key, and a nearby phone.
`getAuthenticators()` returns real per-authenticator entries only on Windows 11 24H2+ (WebAuthn API v9), each
targeted by its `pbAuthenticatorId`; older builds return a single synthetic entry standing for the OS prompt.

### macOS

`getAssertion` drives AuthenticationServices, whose sheet offers the platform passkey plus a security key and a
nearby device. It delivers its result asynchronously and demands two things a plain library can't fake: a
presentation anchor (a key window) and an app signed with an associated-domains entitlement binding it to the
relying party. So it works from a Cocoa app that supplies them, and fails cleanly (rather than wrongly) from a
headless process. If the app isn't associated with the domain, the ceremony fails with AuthenticationServices'
own "not associated with domain" message; the fix is to sign with `webcredentials:<rpId>` and host an
`apple-app-site-association` file. This path returns the credential's own `rawClientDataJSON`, since
AuthenticationServices builds `clientDataJSON` itself.

The macOS security-key path (CTAP over IOKit HID) and the hybrid path sidestep all of that: they speak CTAP
directly and build `clientDataJSON` from the request's `origin`, so they need no Cocoa app.

### Linux

There's no system picker, so `getAssertion(request)` throws `PasskeyUnavailableException` rather than pick a key
for you. Enumerate the connected FIDO2 security keys with `getAuthenticators()` and assert against one with
`getAssertion(request, key)`, spoken over `libfido2` (`fido_dev_get_assert`); the key drives its own user gesture
(a touch, PIN, or biometric).

## PRF / hmac-secret

Set `PasskeyRequest.prfEvalFirst()` to request the WebAuthn PRF (hmac-secret) extension. Warden derives the salt
exactly as a browser does (`SHA-256("WebAuthn PRF" || 0x00 || input)`) and returns the result in
`PasskeyAssertion.prfOutput()`. It's wired on the Windows and Linux assertions; the macOS AuthenticationServices
path doesn't expose it.

## License

[MIT](LICENSE) © Alessandro Autiero
