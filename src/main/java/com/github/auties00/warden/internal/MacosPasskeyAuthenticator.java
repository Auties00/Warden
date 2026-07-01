package com.github.auties00.warden.internal;

import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.PasskeyCancelledException;
import com.github.auties00.warden.PasskeyException;
import com.github.auties00.warden.PasskeyFailedException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.PasskeyUnavailableException;
import com.github.auties00.warden.internal.bindings.macos.ObjC;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

/**
 * macOS passkey backend, driving the AuthenticationServices framework through the Objective-C runtime via the
 * {@link ObjC} bridge.
 *
 * <p>AuthenticationServices is the only passkey API on macOS and it is Objective-C with no C entry point, so
 * {@link #assertWith} builds an {@code ASAuthorizationPlatformPublicKeyCredentialProvider} assertion request,
 * hands it to an {@code ASAuthorizationController}, and pumps a CoreFoundation run loop until the controller's
 * delegate (an Objective-C class synthesised at runtime) reports completion. The credential's own
 * {@code rawClientDataJSON} is returned, because AuthenticationServices builds the {@code clientDataJSON}
 * itself from the app's associated relying party rather than from the {@link PasskeyRequest#origin() origin}.
 *
 * @implNote <b>Experimental.</b> AuthenticationServices delivers its result asynchronously on the main thread
 * and demands a presentation anchor (a key window) and an app bound to the relying party by an
 * associated-domains entitlement. A library cannot synthesise those, so this backend works only when Warden
 * runs inside a Cocoa application that has a key window and the entitlement; in a headless or non-app process
 * the ceremony fails cleanly with a {@link PasskeyException} (typically a timeout) rather than returning a
 * wrong assertion. It is not exercised by continuous integration, which has no UI session.
 */
final class MacosPasskeyAuthenticator extends BasePasskeyAuthenticator {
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
    MacosPasskeyAuthenticator() throws PasskeyException {
        super(Platform.MACOS);
        try {
            var arena = Arena.global();
            ObjC.dlopen(arena, AUTHENTICATION_SERVICES);
            ObjC.dlopen(arena, APP_KIT);
            if (ObjC.objc_getClass(PROVIDER_CLASS).address() == 0) {
                throw new PasskeyUnavailableException("AuthenticationServices passkey provider is unavailable");
            }
        } catch (PasskeyException exception) {
            throw exception;
        } catch (Throwable throwable) {
            throw new PasskeyUnavailableException("The macOS AuthenticationServices API is unavailable", throwable);
        }
    }

    @Override
    PasskeyAssertion assertWith(PasskeyRequest request, byte[] clientDataJson, long nativeWindowHandle)
            throws PasskeyException {
        try (var arena = Arena.ofConfined()) {
            var provider = ObjC.msgSend(
                    ObjC.msgSend(ObjC.objc_getClass(PROVIDER_CLASS), ObjC.sel("alloc")),
                    ObjC.sel("initWithRelyingPartyIdentifier:"),
                    ObjC.nsString(arena, request.relyingPartyId()));
            var challenge = ObjC.nsData(arena, request.challenge());
            var assertionRequest = ObjC.msgSend(provider,
                    ObjC.sel("createCredentialAssertionRequestWithChallenge:"), challenge);
            ObjC.msgSendVoid(assertionRequest, ObjC.sel("setUserVerificationPreference:"),
                    ObjC.nsString(arena, request.userVerification().wireValue()));
            applyAllowList(arena, request, assertionRequest);

            var requests = ObjC.msgSend(ObjC.objc_getClass("NSArray"), ObjC.sel("arrayWithObject:"), assertionRequest);
            var controller = ObjC.msgSend(
                    ObjC.msgSend(ObjC.objc_getClass("ASAuthorizationController"), ObjC.sel("alloc")),
                    ObjC.sel("initWithAuthorizationRequests:"), requests);
            var delegate = ObjC.msgSend(ObjC.msgSend(delegateClass(), ObjC.sel("alloc")), ObjC.sel("init"));
            ObjC.msgSendVoid(controller, ObjC.sel("setDelegate:"), delegate);
            ObjC.msgSendVoid(controller, ObjC.sel("setPresentationContextProvider:"), delegate);

            var result = new Result();
            result.windowHandle = nativeWindowHandle;
            current = result;
            try {
                ObjC.msgSendVoid(controller, ObjC.sel("performRequests"));
                pumpUntilDone(result, request);
            } finally {
                current = null;
            }

            if (result.canceled) {
                throw new PasskeyCancelledException("the user cancelled the macOS passkey prompt");
            }
            if (result.error != null) {
                throw new PasskeyFailedException("AuthenticationServices ceremony failed: " + result.error);
            }
            if (!result.done) {
                throw new PasskeyFailedException("AuthenticationServices ceremony did not complete; a macOS passkey "
                        + "prompt needs a Cocoa app with a key window and an associated-domains entitlement");
            }
            return new PasskeyAssertion(
                    require(result.credentialId, "credentialID"),
                    require(result.authenticatorData, "rawAuthenticatorData"),
                    result.clientDataJson != null ? result.clientDataJson : clientDataJson,
                    require(result.signature, "signature"),
                    result.userHandle, result.prfOutput);
        }
    }

    /**
     * Sets the request's allowed credentials when the request carries an allow list.
     */
    private void applyAllowList(Arena arena, PasskeyRequest request, MemorySegment assertionRequest) {
        var allowList = request.allowedCredentialIds();
        if (allowList.length == 0) {
            return;
        }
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
        var deadline = System.nanoTime() + request.timeout().toNanos();
        while (!result.done && System.nanoTime() < deadline) {
            try {
                var ignored = (int) CF_RUN_LOOP_RUN_IN_MODE.invokeExact(K_CF_RUN_LOOP_DEFAULT_MODE, 0.1d, true);
            } catch (Throwable throwable) {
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
        synchronized (MacosPasskeyAuthenticator.class) {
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
        var arena = Arena.global();
        var lookup = MethodHandles.lookup();
        var cls = ObjC.allocateClassPair(ObjC.objc_getClass("NSObject"), "WardenAuthorizationDelegate");
        try {
            var voidCallback = FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS);
            var anchorCallback = FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS);
            var onSuccess = Linker.nativeLinker().upcallStub(lookup.findStatic(MacosPasskeyAuthenticator.class,
                    "onSuccess", MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class,
                            MemorySegment.class, MemorySegment.class)), voidCallback, arena);
            var onError = Linker.nativeLinker().upcallStub(lookup.findStatic(MacosPasskeyAuthenticator.class,
                    "onError", MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class,
                            MemorySegment.class, MemorySegment.class)), voidCallback, arena);
            var onAnchor = Linker.nativeLinker().upcallStub(lookup.findStatic(MacosPasskeyAuthenticator.class,
                    "onAnchor", MethodType.methodType(MemorySegment.class, MemorySegment.class, MemorySegment.class,
                            MemorySegment.class)), anchorCallback, arena);
            ObjC.addMethod(cls, ObjC.sel("authorizationController:didCompleteWithAuthorization:"), onSuccess, "v@:@@");
            ObjC.addMethod(cls, ObjC.sel("authorizationController:didCompleteWithError:"), onError, "v@:@@");
            ObjC.addMethod(cls, ObjC.sel("presentationAnchorForAuthorizationController:"), onAnchor, "@@:@");
            ObjC.registerClassPair(cls);
            return cls;
        } catch (ReflectiveOperationException exception) {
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
        try {
            var credential = ObjC.msgSend(authorization, ObjC.sel("credential"));
            result.authenticatorData = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("rawAuthenticatorData")));
            result.signature = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("signature")));
            result.credentialId = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("credentialID")));
            result.userHandle = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("userID")));
            result.clientDataJson = ObjC.dataToBytes(ObjC.msgSend(credential, ObjC.sel("rawClientDataJSON")));
        } catch (Throwable throwable) {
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
            if (ObjC.msgSendLong(error, ObjC.sel("code")) == AS_AUTHORIZATION_ERROR_CANCELED) {
                result.canceled = true;
                return;
            }
            var description = ObjC.msgSend(error, ObjC.sel("localizedDescription"));
            var utf8 = ObjC.msgSend(description, ObjC.sel("UTF8String"));
            result.error = utf8.address() == 0 ? "unknown error"
                    : utf8.reinterpret(Long.MAX_VALUE).getString(0);
        } catch (Throwable throwable) {
            result.error = "unknown error";
        } finally {
            result.done = true;
        }
    }

    /**
     * {@code -[delegate presentationAnchorForAuthorizationController:]}: returns the app's key window, if any.
     */
    @SuppressWarnings("unused")
    private static MemorySegment onAnchor(MemorySegment self, MemorySegment cmd, MemorySegment controller) {
        try {
            var result = current;
            if (result != null && result.windowHandle != 0) {
                return MemorySegment.ofAddress(result.windowHandle);
            }
            var application = ObjC.msgSend(ObjC.objc_getClass("NSApplication"), ObjC.sel("sharedApplication"));
            if (application.address() == 0) {
                return MemorySegment.NULL;
            }
            var window = ObjC.msgSend(application, ObjC.sel("keyWindow"));
            if (window.address() == 0) {
                window = ObjC.msgSend(application, ObjC.sel("mainWindow"));
            }
            return window;
        } catch (Throwable throwable) {
            return MemorySegment.NULL;
        }
    }

    /**
     * Validates that a delegate-supplied component is present.
     */
    private static byte[] require(byte[] value, String field) throws PasskeyException {
        if (value == null) {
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
        private volatile long windowHandle;
        private volatile String error;
        private volatile byte[] authenticatorData;
        private volatile byte[] signature;
        private volatile byte[] credentialId;
        private volatile byte[] userHandle;
        private volatile byte[] clientDataJson;
        private final byte[] prfOutput = null;
    }
}
