// Hand-curated FFM binding in the jextract style.
//
// libfido2's handle types (fido_dev_t, fido_assert_t, fido_dev_info_t) are opaque, so only functions
// are bound; no struct layouts are needed. Regenerate the equivalent with jextract/generate-linux.sh on
// a Linux host with the libfido2 development headers (libfido2-dev) installed.

package com.github.auties00.warden.internal.bindings.linux;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

public final class Fido2 {

    private Fido2() {
        // Should not be called directly
    }

    static final Arena LIBRARY_ARENA = Arena.ofAuto();

    static final SymbolLookup SYMBOL_LOOKUP = SymbolLookup.libraryLookup("libfido2.so.1", LIBRARY_ARENA)
            .or(SymbolLookup.loaderLookup())
            .or(Linker.nativeLinker().defaultLookup());

    private static final Linker LINKER = Linker.nativeLinker();

    private static final int FIDO_OK = 0x00;
    /**
     * {@snippet lang=c : #define FIDO_OK 0x00 }
     */
    public static int FIDO_OK() {
        return FIDO_OK;
    }

    private static final int FIDO_OPT_OMIT = 0;
    /**
     * {@snippet lang=c : FIDO_OPT_OMIT = 0 }
     */
    public static int FIDO_OPT_OMIT() {
        return FIDO_OPT_OMIT;
    }

    private static final int FIDO_OPT_FALSE = 1;
    /**
     * {@snippet lang=c : FIDO_OPT_FALSE = 1 }
     */
    public static int FIDO_OPT_FALSE() {
        return FIDO_OPT_FALSE;
    }

    private static final int FIDO_OPT_TRUE = 2;
    /**
     * {@snippet lang=c : FIDO_OPT_TRUE = 2 }
     */
    public static int FIDO_OPT_TRUE() {
        return FIDO_OPT_TRUE;
    }

    private static final int FIDO_EXT_HMAC_SECRET = 0x01;
    /**
     * {@snippet lang=c : #define FIDO_EXT_HMAC_SECRET 0x01 }
     */
    public static int FIDO_EXT_HMAC_SECRET() {
        return FIDO_EXT_HMAC_SECRET;
    }

    private static final int FIDO_ERR_OPERATION_DENIED = 0x27;
    /**
     * {@snippet lang=c : #define FIDO_ERR_OPERATION_DENIED 0x27 }
     */
    public static int FIDO_ERR_OPERATION_DENIED() {
        return FIDO_ERR_OPERATION_DENIED;
    }

    private static final int FIDO_ERR_KEEPALIVE_CANCEL = 0x2d;
    /**
     * {@snippet lang=c : #define FIDO_ERR_KEEPALIVE_CANCEL 0x2d }
     */
    public static int FIDO_ERR_KEEPALIVE_CANCEL() {
        return FIDO_ERR_KEEPALIVE_CANCEL;
    }

    private static final int FIDO_ERR_NO_CREDENTIALS = 0x2e;
    /**
     * {@snippet lang=c : #define FIDO_ERR_NO_CREDENTIALS 0x2e }
     */
    public static int FIDO_ERR_NO_CREDENTIALS() {
        return FIDO_ERR_NO_CREDENTIALS;
    }

    private static final int FIDO_ERR_USER_ACTION_TIMEOUT = 0x2f;
    /**
     * {@snippet lang=c : #define FIDO_ERR_USER_ACTION_TIMEOUT 0x2f }
     */
    public static int FIDO_ERR_USER_ACTION_TIMEOUT() {
        return FIDO_ERR_USER_ACTION_TIMEOUT;
    }

    private static final int FIDO_ERR_PIN_INVALID = 0x31;
    /**
     * {@snippet lang=c : #define FIDO_ERR_PIN_INVALID 0x31 }
     */
    public static int FIDO_ERR_PIN_INVALID() {
        return FIDO_ERR_PIN_INVALID;
    }

    private static final int FIDO_ERR_PIN_BLOCKED = 0x32;
    /**
     * {@snippet lang=c : #define FIDO_ERR_PIN_BLOCKED 0x32 }
     */
    public static int FIDO_ERR_PIN_BLOCKED() {
        return FIDO_ERR_PIN_BLOCKED;
    }

    private static final int FIDO_ERR_PIN_AUTH_BLOCKED = 0x34;
    /**
     * {@snippet lang=c : #define FIDO_ERR_PIN_AUTH_BLOCKED 0x34 }
     */
    public static int FIDO_ERR_PIN_AUTH_BLOCKED() {
        return FIDO_ERR_PIN_AUTH_BLOCKED;
    }

    private static final int FIDO_ERR_PIN_REQUIRED = 0x36;
    /**
     * {@snippet lang=c : #define FIDO_ERR_PIN_REQUIRED 0x36 }
     */
    public static int FIDO_ERR_PIN_REQUIRED() {
        return FIDO_ERR_PIN_REQUIRED;
    }

    private static final int FIDO_ERR_ACTION_TIMEOUT = 0x3a;
    /**
     * {@snippet lang=c : #define FIDO_ERR_ACTION_TIMEOUT 0x3a }
     */
    public static int FIDO_ERR_ACTION_TIMEOUT() {
        return FIDO_ERR_ACTION_TIMEOUT;
    }

    private static final int FIDO_ERR_UV_BLOCKED = 0x3c;
    /**
     * {@snippet lang=c : #define FIDO_ERR_UV_BLOCKED 0x3c }
     */
    public static int FIDO_ERR_UV_BLOCKED() {
        return FIDO_ERR_UV_BLOCKED;
    }

    private static final int FIDO_ERR_UV_INVALID = 0x3f;
    /**
     * {@snippet lang=c : #define FIDO_ERR_UV_INVALID 0x3f }
     */
    public static int FIDO_ERR_UV_INVALID() {
        return FIDO_ERR_UV_INVALID;
    }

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

    private static final MethodHandle FIDO_INIT = handle("fido_init",
            FunctionDescriptor.ofVoid(JAVA_INT));

    public static void fido_init(int flags) {
        try {
            FIDO_INIT.invokeExact(flags);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_STRERR = handle("fido_strerr",
            FunctionDescriptor.of(ADDRESS, JAVA_INT));

    public static MemorySegment fido_strerr(int n) {
        try {
            return (MemorySegment) FIDO_STRERR.invokeExact(n);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_NEW = handle("fido_assert_new",
            FunctionDescriptor.of(ADDRESS));

    public static MemorySegment fido_assert_new() {
        try {
            return (MemorySegment) FIDO_ASSERT_NEW.invokeExact();
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_FREE = handle("fido_assert_free",
            FunctionDescriptor.ofVoid(ADDRESS));

    public static void fido_assert_free(MemorySegment assertPointer) {
        try {
            FIDO_ASSERT_FREE.invokeExact(assertPointer);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_SET_RP = handle("fido_assert_set_rp",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));

    public static int fido_assert_set_rp(MemorySegment assertHandle, MemorySegment id) {
        try {
            return (int) FIDO_ASSERT_SET_RP.invokeExact(assertHandle, id);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_SET_CLIENTDATA_HASH = handle("fido_assert_set_clientdata_hash",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG));

    public static int fido_assert_set_clientdata_hash(MemorySegment assertHandle, MemorySegment hash, long len) {
        try {
            return (int) FIDO_ASSERT_SET_CLIENTDATA_HASH.invokeExact(assertHandle, hash, len);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_ALLOW_CRED = handle("fido_assert_allow_cred",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG));

    public static int fido_assert_allow_cred(MemorySegment assertHandle, MemorySegment id, long len) {
        try {
            return (int) FIDO_ASSERT_ALLOW_CRED.invokeExact(assertHandle, id, len);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_SET_UV = handle("fido_assert_set_uv",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));

    public static int fido_assert_set_uv(MemorySegment assertHandle, int opt) {
        try {
            return (int) FIDO_ASSERT_SET_UV.invokeExact(assertHandle, opt);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_SET_EXTENSIONS = handle("fido_assert_set_extensions",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));

    public static int fido_assert_set_extensions(MemorySegment assertHandle, int flags) {
        try {
            return (int) FIDO_ASSERT_SET_EXTENSIONS.invokeExact(assertHandle, flags);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_SET_HMAC_SALT = handle("fido_assert_set_hmac_salt",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG));

    public static int fido_assert_set_hmac_salt(MemorySegment assertHandle, MemorySegment salt, long len) {
        try {
            return (int) FIDO_ASSERT_SET_HMAC_SALT.invokeExact(assertHandle, salt, len);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_COUNT = handle("fido_assert_count",
            FunctionDescriptor.of(JAVA_LONG, ADDRESS));

    public static long fido_assert_count(MemorySegment assertHandle) {
        try {
            return (long) FIDO_ASSERT_COUNT.invokeExact(assertHandle);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_AUTHDATA_RAW_PTR = handle("fido_assert_authdata_raw_ptr",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG));

    public static MemorySegment fido_assert_authdata_raw_ptr(MemorySegment assertHandle, long idx) {
        try {
            return (MemorySegment) FIDO_ASSERT_AUTHDATA_RAW_PTR.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_AUTHDATA_RAW_LEN = handle("fido_assert_authdata_raw_len",
            FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_LONG));

    public static long fido_assert_authdata_raw_len(MemorySegment assertHandle, long idx) {
        try {
            return (long) FIDO_ASSERT_AUTHDATA_RAW_LEN.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_SIG_PTR = handle("fido_assert_sig_ptr",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG));

    public static MemorySegment fido_assert_sig_ptr(MemorySegment assertHandle, long idx) {
        try {
            return (MemorySegment) FIDO_ASSERT_SIG_PTR.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_SIG_LEN = handle("fido_assert_sig_len",
            FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_LONG));

    public static long fido_assert_sig_len(MemorySegment assertHandle, long idx) {
        try {
            return (long) FIDO_ASSERT_SIG_LEN.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_ID_PTR = handle("fido_assert_id_ptr",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG));

    public static MemorySegment fido_assert_id_ptr(MemorySegment assertHandle, long idx) {
        try {
            return (MemorySegment) FIDO_ASSERT_ID_PTR.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_ID_LEN = handle("fido_assert_id_len",
            FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_LONG));

    public static long fido_assert_id_len(MemorySegment assertHandle, long idx) {
        try {
            return (long) FIDO_ASSERT_ID_LEN.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_USER_ID_PTR = handle("fido_assert_user_id_ptr",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG));

    public static MemorySegment fido_assert_user_id_ptr(MemorySegment assertHandle, long idx) {
        try {
            return (MemorySegment) FIDO_ASSERT_USER_ID_PTR.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_USER_ID_LEN = handle("fido_assert_user_id_len",
            FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_LONG));

    public static long fido_assert_user_id_len(MemorySegment assertHandle, long idx) {
        try {
            return (long) FIDO_ASSERT_USER_ID_LEN.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_HMAC_SECRET_PTR = handle("fido_assert_hmac_secret_ptr",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG));

    public static MemorySegment fido_assert_hmac_secret_ptr(MemorySegment assertHandle, long idx) {
        try {
            return (MemorySegment) FIDO_ASSERT_HMAC_SECRET_PTR.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_ASSERT_HMAC_SECRET_LEN = handle("fido_assert_hmac_secret_len",
            FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_LONG));

    public static long fido_assert_hmac_secret_len(MemorySegment assertHandle, long idx) {
        try {
            return (long) FIDO_ASSERT_HMAC_SECRET_LEN.invokeExact(assertHandle, idx);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_NEW = handle("fido_dev_new",
            FunctionDescriptor.of(ADDRESS));

    public static MemorySegment fido_dev_new() {
        try {
            return (MemorySegment) FIDO_DEV_NEW.invokeExact();
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_FREE = handle("fido_dev_free",
            FunctionDescriptor.ofVoid(ADDRESS));

    public static void fido_dev_free(MemorySegment devPointer) {
        try {
            FIDO_DEV_FREE.invokeExact(devPointer);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_OPEN = handle("fido_dev_open",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));

    public static int fido_dev_open(MemorySegment devHandle, MemorySegment path) {
        try {
            return (int) FIDO_DEV_OPEN.invokeExact(devHandle, path);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_CLOSE = handle("fido_dev_close",
            FunctionDescriptor.of(JAVA_INT, ADDRESS));

    public static int fido_dev_close(MemorySegment devHandle) {
        try {
            return (int) FIDO_DEV_CLOSE.invokeExact(devHandle);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_GET_ASSERT = handle("fido_dev_get_assert",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));

    public static int fido_dev_get_assert(MemorySegment devHandle, MemorySegment assertHandle, MemorySegment pin) {
        try {
            return (int) FIDO_DEV_GET_ASSERT.invokeExact(devHandle, assertHandle, pin);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_INFO_NEW = handle("fido_dev_info_new",
            FunctionDescriptor.of(ADDRESS, JAVA_LONG));

    public static MemorySegment fido_dev_info_new(long n) {
        try {
            return (MemorySegment) FIDO_DEV_INFO_NEW.invokeExact(n);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_INFO_FREE = handle("fido_dev_info_free",
            FunctionDescriptor.ofVoid(ADDRESS, JAVA_LONG));

    public static void fido_dev_info_free(MemorySegment devInfoPointer, long n) {
        try {
            FIDO_DEV_INFO_FREE.invokeExact(devInfoPointer, n);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_INFO_MANIFEST = handle("fido_dev_info_manifest",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS));

    public static int fido_dev_info_manifest(MemorySegment devInfo, long ilen, MemorySegment olen) {
        try {
            return (int) FIDO_DEV_INFO_MANIFEST.invokeExact(devInfo, ilen, olen);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_INFO_PTR = handle("fido_dev_info_ptr",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG));

    public static MemorySegment fido_dev_info_ptr(MemorySegment devInfo, long i) {
        try {
            return (MemorySegment) FIDO_DEV_INFO_PTR.invokeExact(devInfo, i);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static final MethodHandle FIDO_DEV_INFO_PATH = handle("fido_dev_info_path",
            FunctionDescriptor.of(ADDRESS, ADDRESS));

    public static MemorySegment fido_dev_info_path(MemorySegment devInfo) {
        try {
            return (MemorySegment) FIDO_DEV_INFO_PATH.invokeExact(devInfo);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }
}
