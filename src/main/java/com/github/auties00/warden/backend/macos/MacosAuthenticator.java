package com.github.auties00.warden.backend.macos;
import com.github.auties00.warden.backend.BaseAuthenticator;
import com.github.auties00.warden.hybrid.HybridBleScanner;

import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.exception.PasskeyCancelledException;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.Authenticator;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyUnavailableException;
import com.github.auties00.warden.backend.macos.bindings.ObjC;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.ArrayList;
import java.util.List;

/**
 * macOS passkey backend, driving the AuthenticationServices framework through the Objective-C runtime via the
 * {@link ObjC} bridge.
 *
 * <p>This backend implements {@link #getAssertion(PasskeyRequest)} through AuthenticationServices, whose sheet
 * offers the platform passkey plus a security key and a nearby device under "other options". Connected security
 * keys are enumerated and asserted against through IOKit HID ({@link MacosSecurityKeys}, speaking CTAP over the
 * FIDO usage page); the nearby-device (hybrid) transport is left to the base class.
 *
 * <p>AuthenticationServices is the only platform-passkey API on macOS and it is Objective-C with no C entry
 * point, so {@link #combinedAssertion} builds an {@code ASAuthorizationPlatformPublicKeyCredentialProvider}
 * assertion request, hands it to an {@code ASAuthorizationController}, and pumps a CoreFoundation run loop until
 * the controller's delegate (an Objective-C class synthesised at runtime) reports completion. The credential's
 * own {@code rawClientDataJSON} is returned, because AuthenticationServices builds the {@code clientDataJSON}
 * itself from the app's associated relying party rather than from the {@link PasskeyRequest#origin() origin}.
 *
 * @implNote AuthenticationServices delivers its result asynchronously on the main thread and demands a
 * presentation anchor (a key window) and an app bound to the relying party by an associated-domains entitlement,
 * neither of which a library can synthesise. Without the entitlement, or without a key window, the ceremony
 * fails cleanly rather than returning a wrong assertion; the failure surfaces AuthenticationServices' own
 * explanation (for a missing entitlement, that the app is "not associated with domain"). It is not exercised by
 * continuous integration, which has no UI session.
 */
public final class MacosAuthenticator extends BaseAuthenticator {
    private static final System.Logger LOG = Log.get(MacosAuthenticator.class);

    private static final String AUTHENTICATION_SERVICES =
            "/System/Library/Frameworks/AuthenticationServices.framework/AuthenticationServices";
    private static final String APP_KIT = "/System/Library/Frameworks/AppKit.framework/AppKit";
    private static final String CORE_FOUNDATION =
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private static final String PROVIDER_CLASS = "ASAuthorizationPlatformPublicKeyCredentialProvider";

    /**
     * {@code ASAuthorizationError.canceled}: the user dismissed the prompt, reported as an empty result.
     */
    private static final long AS_AUTHORIZATION_ERROR_CANCELED = 1001;

    /**
     * The opaque {@link Authenticator#handle()} of the synthetic entry standing for the macOS platform
     * authenticator. Targeting it runs AuthenticationServices, the same as {@link #getAssertion(PasskeyRequest)}.
     */
    private static final String HANDLE_PLATFORM = "macos-platform";

    /**
     * Shared run-loop pump and its default-mode constant, resolved from CoreFoundation.
     */
    private static final MethodHandle CF_RUN_LOOP_RUN_IN_MODE;
    private static final MemorySegment K_CF_RUN_LOOP_DEFAULT_MODE;

    /**
     * The synthesised delegate class and the upcall stubs backing its methods, built once.
     */
    private static volatile MemorySegment delegateClass;

    /**
     * The in-flight ceremony result, set by the delegate callbacks. Ceremonies run sequentially.
     */
    private static volatile Result current;

    static {
        var cf = SymbolLookup.libraryLookup(CORE_FOUNDATION, Arena.global());
        CF_RUN_LOOP_RUN_IN_MODE = Linker.nativeLinker().downcallHandle(
                cf.findOrThrow("CFRunLoopRunInMode"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_DOUBLE, ValueLayout.JAVA_BOOLEAN));
        K_CF_RUN_LOOP_DEFAULT_MODE = cf.findOrThrow("kCFRunLoopDefaultMode")
                .reinterpret(ValueLayout.ADDRESS.byteSize())
                .get(ValueLayout.ADDRESS, 0);
    }

    /**
     * Constructs the backend, loading AuthenticationServices and confirming the passkey provider class.
     *
     * @throws PasskeyException if the Objective-C runtime or AuthenticationServices is unavailable
     */
    public MacosAuthenticator() throws PasskeyException {
        try {
            var arena = Arena.global();
            LOG.log(Level.TRACE, () -> "dlopen(" + AUTHENTICATION_SERVICES + ")");
            ObjC.dlopen(arena, AUTHENTICATION_SERVICES);
            LOG.log(Level.TRACE, () -> "dlopen(" + APP_KIT + ")");
            ObjC.dlopen(arena, APP_KIT);
            LOG.log(Level.TRACE, () -> "objc_getClass(" + PROVIDER_CLASS + ")");
            if (ObjC.objc_getClass(PROVIDER_CLASS).address() == 0) {
                LOG.log(Level.WARNING, "AuthenticationServices passkey provider class is unavailable: " + PROVIDER_CLASS);
                throw new PasskeyUnavailableException("AuthenticationServices passkey provider is unavailable");
            }
            LOG.log(Level.DEBUG, "macOS AuthenticationServices backend initialised");
        } catch (PasskeyException exception) {
            throw exception;
        } catch (Throwable throwable) {
            LOG.log(Level.ERROR, "The macOS AuthenticationServices API is unavailable", throwable);
            throw new PasskeyUnavailableException("The macOS AuthenticationServices API is unavailable", throwable);
        }
    }

    @Override
    protected PasskeyAssertion combinedAssertion(PasskeyRequest request, byte[] clientDataJson) throws PasskeyException {
        LOG.log(Level.INFO, () -> "AuthenticationServices assertion ceremony starting for rpId=" + request.relyingPartyId());
        try (var arena = Arena.ofConfined()) {
            LOG.log(Level.DEBUG, "Building ASAuthorizationPlatformPublicKeyCredential assertion request");
            LOG.log(Level.TRACE, "msgSend: alloc/initWithRelyingPartyIdentifier: on " + PROVIDER_CLASS);
            var provider = ObjC.msgSend(
                    ObjC.msgSend(ObjC.objc_getClass(PROVIDER_CLASS), ObjC.sel("alloc")),
                    ObjC.sel("initWithRelyingPartyIdentifier:"),
                    ObjC.nsString(arena, request.relyingPartyId()));
            LOG.log(Level.TRACE, () -> "msgSend: nsData(challenge) length=" + request.challenge().length);
            var challenge = ObjC.nsData(arena, request.challenge());
            var assertionRequest = ObjC.msgSend(provider,
                    ObjC.sel("createCredentialAssertionRequestWithChallenge:"), challenge);
            LOG.log(Level.TRACE, () -> "msgSend: setUserVerificationPreference:" + request.userVerification().wireValue());
            ObjC.msgSendVoid(assertionRequest, ObjC.sel("setUserVerificationPreference:"),
                    ObjC.nsString(arena, request.userVerification().wireValue()));
            applyAllowList(arena, request, assertionRequest);

            LOG.log(Level.TRACE, "msgSend: building ASAuthorizationController with delegate");
            var requests = ObjC.msgSend(ObjC.objc_getClass("NSArray"), ObjC.sel("arrayWithObject:"), assertionRequest);
            var controller = ObjC.msgSend(
                    ObjC.msgSend(ObjC.objc_getClass("ASAuthorizationController"), ObjC.sel("alloc")),
                    ObjC.sel("initWithAuthorizationRequests:"), requests);
            var delegate = ObjC.msgSend(ObjC.msgSend(delegateClass(), ObjC.sel("alloc")), ObjC.sel("init"));
            ObjC.msgSendVoid(controller, ObjC.sel("setDelegate:"), delegate);
            ObjC.msgSendVoid(controller, ObjC.sel("setPresentationContextProvider:"), delegate);

            var result = new Result();
            current = result;
            try {
                LOG.log(Level.TRACE, "msgSend: performRequests");
                ObjC.msgSendVoid(controller, ObjC.sel("performRequests"));
                pumpUntilDone(result, request);
            } finally {
                current = null;
            }

            if (result.canceled) {
                LOG.log(Level.DEBUG, "AuthenticationServices ceremony cancelled by the user");
                throw new PasskeyCancelledException("the user cancelled the macOS passkey prompt");
            }
            if (result.error != null) {
                LOG.log(Level.ERROR, "AuthenticationServices ceremony failed: " + result.error);
                throw new PasskeyFailedException("AuthenticationServices ceremony failed: " + result.error);
            }
            if (!result.done) {
                LOG.log(Level.WARNING, "AuthenticationServices ceremony did not complete (no key window / Cocoa app)");
                throw new PasskeyFailedException("AuthenticationServices ceremony did not complete: a macOS "
                        + "platform passkey prompt must run inside a Cocoa app with a key window");
            }
            LOG.log(Level.INFO, () -> "AuthenticationServices assertion completed (credentialId="
                    + (result.credentialId != null ? result.credentialId.length : 0) + " bytes)");
            return new PasskeyAssertion(
                    require(result.credentialId, "credentialID"),
                    require(result.authenticatorData, "rawAuthenticatorData"),
                    result.clientDataJson != null ? result.clientDataJson : clientDataJson,
                    require(result.signature, "signature"),
                    result.userHandle, result.prfOutput);
        }
    }

    @Override
    protected HybridBleScanner hybridBleScanner() {
        // CoreBluetooth watches for the phone's caBLE advertisement; entitlement-free.
        return new MacosBleScanner();
    }

    @Override
    protected List<Authenticator> authenticators() {
        // The platform authenticator (AuthenticationServices) is always available as a synthetic entry; the
        // connected security keys are enumerated through IOKit HID (usage page 0xF1D0).
        LOG.log(Level.DEBUG, "Listing macOS authenticators (platform passkey + IOKit HID security keys)");
        var result = new ArrayList<Authenticator>();
        result.add(new Authenticator("iCloud Keychain passkey", HANDLE_PLATFORM));
        result.addAll(MacosSecurityKeys.enumerate());
        LOG.log(Level.DEBUG, () -> "Enumerated " + result.size() + " macOS authenticator(s)");
        return List.copyOf(result);
    }

    @Override
    protected PasskeyAssertion authenticatorAssertion(PasskeyRequest request, byte[] clientDataJson, Authenticator authenticator)
            throws PasskeyException {
        var handle = authenticator.handle();
        if (HANDLE_PLATFORM.equals(handle)) {
            LOG.log(Level.DEBUG, "Authenticator assertion routed to the AuthenticationServices platform path");
            return combinedAssertion(request, clientDataJson);
        }
        if (handle.startsWith(MacosSecurityKeys.HANDLE_PREFIX)) {
            LOG.log(Level.DEBUG, () -> "Authenticator assertion routed to the IOKit security-key path (handle=" + handle + ")");
            return MacosSecurityKeys.assertAgainst(handle, request, clientDataJson);
        }
        LOG.log(Level.WARNING, () -> "Unknown macOS authenticator handle: " + handle);
        throw new PasskeyUnavailableException("unknown macOS authenticator handle: " + handle);
    }

    /**
     * Sets the request's allowed credentials when the request carries an allow list.
     */
    private void applyAllowList(Arena arena, PasskeyRequest request, MemorySegment assertionRequest) {
        var allowList = request.allowedCredentialIds();
        if (allowList.length == 0) {
            return;
        }
        LOG.log(Level.TRACE, () -> "Applying allow list of " + allowList.length + " credential(s)");
        var array = ObjC.msgSend(ObjC.objc_getClass("NSMutableArray"), ObjC.sel("array"));
        var descriptorClass = ObjC.objc_getClass("ASAuthorizationPlatformPublicKeyCredentialDescriptor");
        for (var id : allowList) {
            var descriptor = ObjC.msgSend(ObjC.msgSend(descriptorClass, ObjC.sel("alloc")),
                    ObjC.sel("initWithCredentialID:"), ObjC.nsData(arena, id));
            ObjC.msgSendVoid(array, ObjC.sel("addObject:"), descriptor);
        }
        ObjC.msgSendVoid(assertionRequest, ObjC.sel("setAllowedCredentials:"), array);
    }

    /**
     * Pumps the current run loop until the delegate reports completion or the request timeout elapses.
     */
    private void pumpUntilDone(Result result, PasskeyRequest request) throws PasskeyException {
        LOG.log(Level.TRACE, () -> "Pumping CoreFoundation run loop (timeout=" + request.timeout() + ")");
        var deadline = System.nanoTime() + request.timeout().toNanos();
        while (!result.done && System.nanoTime() < deadline) {
            try {
                var ignored = (int) CF_RUN_LOOP_RUN_IN_MODE.invokeExact(K_CF_RUN_LOOP_DEFAULT_MODE, 0.1d, true);
            } catch (Throwable throwable) {
                LOG.log(Level.ERROR, "Failed to pump the AuthenticationServices run loop", throwable);
                throw new PasskeyFailedException("Failed to pump the AuthenticationServices run loop", throwable);
            }
        }
    }

    /**
     * Returns the synthesised delegate/presentation-context class, building and registering it once.
     */
    private static MemorySegment delegateClass() {
        var cls = delegateClass;
        if (cls != null) {
            return cls;
        }
        synchronized (MacosAuthenticator.class) {
            if (delegateClass == null) {
                delegateClass = buildDelegateClass();
            }
            return delegateClass;
        }
    }

    /**
     * Allocates, populates, and registers the Objective-C delegate class backing the ceremony callbacks.
     */
    private static MemorySegment buildDelegateClass() {
        LOG.log(Level.TRACE, "Synthesising Objective-C delegate class WardenAuthorizationDelegate");
        var arena = Arena.global();
        var lookup = MethodHandles.lookup();
        var cls = ObjC.allocateClassPair(ObjC.objc_getClass("NSObject"), "WardenAuthorizationDelegate");
        try {
            var voidCallback = FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS);
            var anchorCallback = FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS);
            var onSuccess = Linker.nativeLinker().upcallStub(lookup.findStatic(MacosAuthenticator.class,
                    "onSuccess", MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class,
                            MemorySegment.class, MemorySegment.class)), voidCallback, arena);
            var onError = Linker.nativeLinker().upcallStub(lookup.findStatic(MacosAuthenticator.class,
                    "onError", MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class,
                            MemorySegment.class, MemorySegment.class)), voidCallback, arena);
            var onAnchor = Linker.nativeLinker().upcallStub(lookup.findStatic(MacosAuthenticator.class,
                    "onAnchor", MethodType.methodType(MemorySegment.class, MemorySegment.class, MemorySegment.class,
                            MemorySegment.class)), anchorCallback, arena);
            ObjC.addMethod(cls, ObjC.sel("authorizationController:didCompleteWithAuthorization:"), onSuccess, "v@:@@");
            ObjC.addMethod(cls, ObjC.sel("authorizationController:didCompleteWithError:"), onError, "v@:@@");
            ObjC.addMethod(cls, ObjC.sel("presentationAnchorForAuthorizationController:"), onAnchor, "@@:@");
            ObjC.registerClassPair(cls);
            LOG.log(Level.DEBUG, "Registered AuthenticationServices delegate class WardenAuthorizationDelegate");
            return cls;
        } catch (ReflectiveOperationException exception) {
            LOG.log(Level.ERROR, "Failed to build the AuthenticationServices delegate", exception);
            throw new IllegalStateException("Failed to build the AuthenticationServices delegate", exception);
        }
    }

    /**
     * {@code -[delegate authorizationController:didCompleteWithAuthorization:]}: extracts the assertion.
     */
    @SuppressWarnings("unused")
    private static void onSuccess(MemorySegment self, MemorySegment cmd, MemorySegment controller, MemorySegment authorization) {
        var result = current;
        if (result == null) {
            return;
        }
        LOG.log(Level.DEBUG, "AuthenticationServices delegate: didCompleteWithAuthorization");
        try {
            var credential = ObjC.msgSend(authorization, ObjC.sel("credential"));
            result.authenticatorData = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("rawAuthenticatorData")));
            result.signature = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("signature")));
            result.credentialId = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("credentialID")));
            result.userHandle = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("userID")));
            result.clientDataJson = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("rawClientDataJSON")));
            LOG.log(Level.TRACE, () -> "Read credential: credentialId="
                    + (result.credentialId != null ? result.credentialId.length : 0) + " bytes, authenticatorData="
                    + (result.authenticatorData != null ? result.authenticatorData.length : 0) + " bytes, signature "
                    + (result.signature != null ? "present" : "absent"));
        } catch (Throwable throwable) {
            LOG.log(Level.WARNING, "Could not read the returned AuthenticationServices credential", throwable);
            result.error = "could not read the returned credential: " + throwable.getMessage();
        } finally {
            result.done = true;
        }
    }

    /**
     * {@code -[delegate authorizationController:didCompleteWithError:]}: records the failure.
     */
    @SuppressWarnings("unused")
    private static void onError(MemorySegment self, MemorySegment cmd, MemorySegment controller, MemorySegment error) {
        var result = current;
        if (result == null) {
            return;
        }
        try {
            var code = ObjC.msgSendLong(error, ObjC.sel("code"));
            LOG.log(Level.DEBUG, () -> "AuthenticationServices delegate: didCompleteWithError code=" + code);
            if (code == AS_AUTHORIZATION_ERROR_CANCELED) {
                LOG.log(Level.DEBUG, "AuthenticationServices reported user cancellation");
                result.canceled = true;
                return;
            }
            var description = nsStringToJava(ObjC.msgSend(error, ObjC.sel("localizedDescription")));
            var reason = nsStringToJava(ObjC.msgSend(error, ObjC.sel("localizedFailureReason")));
            result.error = describeError(description, reason);
            LOG.log(Level.WARNING, () -> "AuthenticationServices error: " + result.error);
        } catch (Throwable throwable) {
            LOG.log(Level.WARNING, "Could not read the AuthenticationServices error", throwable);
            result.error = "unknown error";
        } finally {
            result.done = true;
        }
    }

    /**
     * Converts an {@code NSString} to a Java string via {@code -UTF8String}, returning {@code null} for a null
     * pointer.
     */
    private static String nsStringToJava(MemorySegment nsString) {
        if (nsString == null || nsString.address() == 0) {
            return null;
        }
        var utf8 = ObjC.msgSend(nsString, ObjC.sel("UTF8String"));
        return utf8.address() == 0 ? null : utf8.reinterpret(Long.MAX_VALUE).getString(0);
    }

    /**
     * Combines an {@code NSError}'s localized description and failure reason into one message.
     */
    private static String describeError(String description, String reason) {
        if (description == null && reason == null) {
            return "unknown error";
        }
        if (reason == null) {
            return description;
        }
        if (description == null) {
            return reason;
        }
        return description + " (" + reason + ")";
    }

    /**
     * {@code -[delegate presentationAnchorForAuthorizationController:]}: returns the app's key window, if any.
     */
    @SuppressWarnings("unused")
    private static MemorySegment onAnchor(MemorySegment self, MemorySegment cmd, MemorySegment controller) {
        LOG.log(Level.TRACE, "AuthenticationServices delegate: presentationAnchorForAuthorizationController: resolving key window");
        try {
            var application = ObjC.msgSend(ObjC.objc_getClass("NSApplication"), ObjC.sel("sharedApplication"));
            if (application.address() == 0) {
                LOG.log(Level.TRACE, "No shared NSApplication; returning NULL presentation anchor");
                return MemorySegment.NULL;
            }
            var window = ObjC.msgSend(application, ObjC.sel("keyWindow"));
            if (window.address() == 0) {
                window = ObjC.msgSend(application, ObjC.sel("mainWindow"));
            }
            var anchor = window;
            LOG.log(Level.TRACE, () -> "Presentation anchor window address=0x" + Long.toHexString(anchor.address()));
            return window;
        } catch (Throwable throwable) {
            LOG.log(Level.TRACE, "Failed to resolve presentation anchor; returning NULL", throwable);
            return MemorySegment.NULL;
        }
    }

    /**
     * Validates that a delegate-supplied component is present.
     */
    private static byte[] require(byte[] value, String field) throws PasskeyException {
        if (value == null) {
            LOG.log(Level.ERROR, () -> "AuthenticationServices returned no " + field);
            throw new PasskeyFailedException("AuthenticationServices returned no " + field);
        }
        return value;
    }

    /**
     * Mutable holder for one ceremony's outcome, written by the delegate callbacks.
     */
    private static final class Result {
        private volatile boolean done;
        private volatile boolean canceled;
        private volatile String error;
        private volatile byte[] authenticatorData;
        private volatile byte[] signature;
        private volatile byte[] credentialId;
        private volatile byte[] userHandle;
        private volatile byte[] clientDataJson;
        private final byte[] prfOutput = null;
    }
}
