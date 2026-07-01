// Hand-maintained Objective-C runtime bridge.
//
// macOS exposes passkeys only through AuthenticationServices, an Objective-C framework with no C entry
// point, so MacosPasskeyAuthenticator drives it through the Objective-C runtime. objc_msgSend cannot be
// jextracted (its prototype is variadic and specialised per call site), so the message sends are issued
// here through per-signature downcall handles. The plain C helpers (objc_getClass, sel_registerName,
// dlopen, the CoreFoundation run loop) can be regenerated with jextract/generate-macos.sh.

package com.github.auties00.warden.internal.bindings.macos;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ConcurrentHashMap;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

public final class ObjC {
    /**
     * {@code dlopen} mode that loads the framework into the global symbol namespace.
     */
    public static final int RTLD_NOW = 0x2;

    private ObjC() {
        // Should not be called directly
    }

    private static final Linker LINKER = Linker.nativeLinker();

    static final Arena LIBRARY_ARENA = Arena.ofAuto();

    static final SymbolLookup SYMBOL_LOOKUP = SymbolLookup.libraryLookup("libobjc.A.dylib", LIBRARY_ARENA)
            .or(SymbolLookup.loaderLookup())
            .or(LINKER.defaultLookup());

    private static final MemorySegment OBJC_MSG_SEND = SYMBOL_LOOKUP.findOrThrow("objc_msgSend");

    private static final ConcurrentHashMap<FunctionDescriptor, MethodHandle> MSG_SEND_CACHE = new ConcurrentHashMap<>();

    private static MethodHandle handle(String name, FunctionDescriptor descriptor) {
        return LINKER.downcallHandle(SYMBOL_LOOKUP.findOrThrow(name), descriptor);
    }

    private static RuntimeException rethrow(Throwable throwable) {
        if (throwable instanceof Error error) {
            throw error;
        }
        if (throwable instanceof RuntimeException runtimeException) {
            throw runtimeException;
        }
        throw new AssertionError("should not reach here", throwable);
    }

    private static final MethodHandle DLOPEN = handle("dlopen",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT));
    private static final MethodHandle OBJC_GET_CLASS = handle("objc_getClass",
            FunctionDescriptor.of(ADDRESS, ADDRESS));
    private static final MethodHandle SEL_REGISTER_NAME = handle("sel_registerName",
            FunctionDescriptor.of(ADDRESS, ADDRESS));
    private static final MethodHandle OBJC_ALLOCATE_CLASS_PAIR = handle("objc_allocateClassPair",
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
    private static final MethodHandle OBJC_REGISTER_CLASS_PAIR = handle("objc_registerClassPair",
            FunctionDescriptor.ofVoid(ADDRESS));
    private static final MethodHandle CLASS_ADD_METHOD = handle("class_addMethod",
            FunctionDescriptor.of(JAVA_BOOLEAN, ADDRESS, ADDRESS, ADDRESS, ADDRESS));

    /**
     * Loads a framework or dylib by path, returning its handle (or {@code NULL} on failure).
     */
    public static MemorySegment dlopen(Arena arena, String path) {
        try {
            return (MemorySegment) DLOPEN.invokeExact(arena.allocateFrom(path), RTLD_NOW);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Returns the Objective-C class with the given name, or {@code NULL} if it is not registered.
     */
    public static MemorySegment objc_getClass(String name) {
        try (var arena = Arena.ofConfined()) {
            return (MemorySegment) OBJC_GET_CLASS.invokeExact(arena.allocateFrom(name));
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Returns the selector for the given method name.
     */
    public static MemorySegment sel(String name) {
        try (var arena = Arena.ofConfined()) {
            return (MemorySegment) SEL_REGISTER_NAME.invokeExact(arena.allocateFrom(name));
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Allocates a new class pair under {@code superclass} with the given name.
     */
    public static MemorySegment allocateClassPair(MemorySegment superclass, String name) {
        try (var arena = Arena.ofConfined()) {
            return (MemorySegment) OBJC_ALLOCATE_CLASS_PAIR.invokeExact(superclass, arena.allocateFrom(name), 0L);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Registers a class pair previously created with {@link #allocateClassPair}.
     */
    public static void registerClassPair(MemorySegment cls) {
        try {
            OBJC_REGISTER_CLASS_PAIR.invokeExact(cls);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Adds a method implementation to a class.
     *
     * @param cls   the class to extend
     * @param sel   the selector the method answers
     * @param imp   the implementation function pointer (an FFM upcall stub)
     * @param types the Objective-C type encoding of the method signature
     * @return whether the method was added
     */
    public static boolean addMethod(MemorySegment cls, MemorySegment sel, MemorySegment imp, String types) {
        try (var arena = Arena.ofConfined()) {
            return (boolean) CLASS_ADD_METHOD.invokeExact(cls, sel, imp, arena.allocateFrom(types));
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Returns a specialised {@code objc_msgSend} downcall handle for the given descriptor, caching it.
     */
    public static MethodHandle msgSendHandle(FunctionDescriptor descriptor) {
        return MSG_SEND_CACHE.computeIfAbsent(descriptor, d -> LINKER.downcallHandle(OBJC_MSG_SEND, d));
    }

    /**
     * Sends a message returning {@code id}, with all arguments passed as pointers.
     */
    public static MemorySegment msgSend(MemorySegment receiver, MemorySegment selector, MemorySegment... args) {
        var layouts = new MemoryLayout[2 + args.length];
        var callArgs = new Object[2 + args.length];
        layouts[0] = ADDRESS;
        layouts[1] = ADDRESS;
        callArgs[0] = receiver;
        callArgs[1] = selector;
        for (var i = 0; i < args.length; i++) {
            layouts[i + 2] = ADDRESS;
            callArgs[i + 2] = args[i];
        }
        var handle = msgSendHandle(FunctionDescriptor.of(ADDRESS, layouts));
        try {
            return (MemorySegment) handle.invokeWithArguments(callArgs);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Sends a message returning {@code id} whose trailing argument is a native pointer plus a length, the
     * shape of {@code +[NSData dataWithBytes:length:]}.
     */
    public static MemorySegment msgSendBytes(MemorySegment receiver, MemorySegment selector, MemorySegment bytes, long length) {
        var handle = msgSendHandle(FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
        try {
            return (MemorySegment) handle.invokeExact(receiver, selector, bytes, length);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Sends a message returning {@code NSUInteger} (a 64-bit unsigned length).
     */
    public static long msgSendLong(MemorySegment receiver, MemorySegment selector) {
        var handle = msgSendHandle(FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS));
        try {
            return (long) handle.invokeExact(receiver, selector);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Sends a message returning {@code void}.
     */
    public static void msgSendVoid(MemorySegment receiver, MemorySegment selector, MemorySegment... args) {
        var layouts = new MemoryLayout[2 + args.length];
        var callArgs = new Object[2 + args.length];
        layouts[0] = ADDRESS;
        layouts[1] = ADDRESS;
        callArgs[0] = receiver;
        callArgs[1] = selector;
        for (var i = 0; i < args.length; i++) {
            layouts[i + 2] = ADDRESS;
            callArgs[i + 2] = args[i];
        }
        var handle = msgSendHandle(FunctionDescriptor.ofVoid(layouts));
        try {
            handle.invokeWithArguments(callArgs);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Builds an autoreleased {@code NSString} from a Java string via {@code +[NSString stringWithUTF8String:]}.
     */
    public static MemorySegment nsString(Arena arena, String value) {
        var nsStringClass = objc_getClass("NSString");
        return msgSend(nsStringClass, sel("stringWithUTF8String:"),
                arena.allocateFrom(value, StandardCharsets.UTF_8));
    }

    /**
     * Builds an autoreleased {@code NSData} copying the given bytes via {@code +[NSData dataWithBytes:length:]}.
     */
    public static MemorySegment nsData(Arena arena, byte[] value) {
        var nsDataClass = objc_getClass("NSData");
        var buffer = arena.allocateFrom(ValueLayout.JAVA_BYTE, value);
        return msgSendBytes(nsDataClass, sel("dataWithBytes:length:"), buffer, value.length);
    }

    /**
     * Copies an {@code NSData} object's bytes into a Java array, or {@code null} when the object is nil.
     */
    public static byte[] dataToBytes(MemorySegment data) {
        if (data == null || data.address() == 0) {
            return null;
        }
        var length = msgSendLong(data, sel("length"));
        if (length <= 0) {
            return new byte[0];
        }
        var bytes = msgSend(data, sel("bytes"));
        return bytes.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
    }
}
