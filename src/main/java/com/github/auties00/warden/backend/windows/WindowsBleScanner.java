package com.github.auties00.warden.backend.windows;
import com.github.auties00.warden.hybrid.HybridBleScanner;
import com.github.auties00.warden.hybrid.crypto.HybridCrypto;
import com.github.auties00.warden.util.Log;

import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import com.github.auties00.warden.exception.PasskeyUnavailableException;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * Watches for the caBLE Bluetooth advertisement on Windows through the WinRT
 * {@code Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher}, driven directly over the COM
 * ABI with the Foreign Function &amp; Memory API (WinRT has no C header, so there is nothing to jextract).
 *
 * <p>The flow is: {@code RoInitialize} the worker thread into the multithreaded apartment, {@code RoActivateInstance}
 * the watcher, {@code QueryInterface} it to {@code IBluetoothLEAdvertisementWatcher}, register a runtime-built
 * {@code ITypedEventHandler} whose vtable methods are FFM upcall stubs, and {@code Start}. Each {@code Received}
 * callback walks the advertisement's {@code 0x16} (16-bit service data) sections for the caBLE UUID ({@code 0xFDE2})
 * followed by a 20-byte value that {@code matches} accepts.
 *
 * @implNote The parameterized {@code ITypedEventHandler<…Watcher,…ReceivedEventArgs>} IID that the runtime queries
 * the handler for is <em>computed</em> at run time via the WinRT parameterized-type instance IID algorithm
 * (RFC&nbsp;4122 v5 over the type signature), rather than hard-coded. This backend has not yet been exercised on
 * real hardware; the vtable indices and IIDs come from the published WinRT metadata.
 */
public final class WindowsBleScanner implements HybridBleScanner {
    private static final System.Logger LOG = Log.get(WindowsBleScanner.class);
    private static final String SHA_1 = "SHA-1";
    private static final Linker LINKER = Linker.nativeLinker();

    private static final String WATCHER_CLASS =
            "Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher";
    private static final int RO_INIT_MULTITHREADED = 1;
    private static final int S_OK = 0;
    private static final int S_FALSE = 1;
    private static final int E_NOINTERFACE = 0x80004002;
    private static final int SCANNING_MODE_ACTIVE = 1;
    private static final int AD_TYPE_SERVICE_DATA_16 = 0x16;

    // IBluetoothLEAdvertisementWatcher vtable slots (after the six IInspectable slots).
    private static final int WATCHER_GET_STATUS = 10;
    private static final int WATCHER_STATUS_ABORTED = 4; // BluetoothLEAdvertisementWatcherStatus.Aborted
    private static final int WATCHER_PUT_SCANNING_MODE = 12;
    private static final int WATCHER_START = 17;
    private static final int WATCHER_STOP = 18;
    private static final int WATCHER_ADD_RECEIVED = 19;
    private static final int ARGS_GET_ADVERTISEMENT = 10;
    private static final int ADVERTISEMENT_GET_DATA_SECTIONS = 12;
    private static final int ADVERTISEMENT_GET_SECTIONS_BY_TYPE = 14;
    private static final int VECTOR_GET_AT = 6;
    private static final int VECTOR_GET_SIZE = 7;
    private static final int SECTION_GET_DATA_TYPE = 6;
    private static final int SECTION_GET_DATA = 8;
    private static final int BUFFER_GET_LENGTH = 7;
    private static final int BYTE_ACCESS_BUFFER = 3;
    // IUnknown vtable slots, shared by every COM interface.
    private static final int QUERY_INTERFACE = 0;
    private static final int RELEASE = 2;

    private static final String IID_IUNKNOWN = "00000000-0000-0000-C000-000000000046";
    private static final String IID_IAGILE_OBJECT = "94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90";
    private static final String IID_IWATCHER = "A6AC336F-F3D3-4297-8D6C-C81EA6623F40";
    private static final String IID_IBUFFER_BYTE_ACCESS = "905A0FEF-BC53-11DF-8C49-001E4FC686DA";

    // Ingredients of the parameterized ITypedEventHandler<Watcher, ReceivedEventArgs> IID.
    private static final String PINTERFACE_NAMESPACE = "11F47AD5-7B73-42C0-ABAE-878B1E16ADEE";
    private static final String TYPED_EVENT_HANDLER_PIID = "9DE1C534-6AE1-11E0-84E1-18A905BCC53F";
    private static final String IID_IRECEIVED_ARGS = "27987DDF-E596-41BE-8D43-9E6731D4A913";
    private static final String RECEIVED_HANDLER_SIGNATURE =
            "pinterface({" + TYPED_EVENT_HANDLER_PIID.toLowerCase() + "};"
            + "rc(Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher;{"
            + IID_IWATCHER.toLowerCase() + "});"
            + "rc(Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementReceivedEventArgs;{"
            + IID_IRECEIVED_ARGS.toLowerCase() + "}))";

    @Override
    public byte[] awaitAdvertisement(Predicate<byte[]> matches, Duration timeout)
            throws PasskeyException, InterruptedException {
        LOG.log(Level.INFO, () -> "scanning for the phone's caBLE Bluetooth advertisement (timeout "
                + timeout.toMillis() + "ms)");
        var arena = Arena.ofAuto(); // upcall stubs must survive on the WinRT callback thread
        var combase = SymbolLookup.libraryLookup("combase.dll", arena);

        var roInitialize = handle(combase, "RoInitialize", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
        var windowsCreateString = handle(combase, "WindowsCreateString",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        var roActivateInstance = handle(combase, "RoActivateInstance",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        LOG.log(Level.TRACE, "resolved combase.dll and its RoInitialize/WindowsCreateString/RoActivateInstance handles");

        var roInitHr = invoke(roInitialize, RO_INIT_MULTITHREADED); // S_OK/S_FALSE/already-init all fine
        LOG.log(Level.DEBUG, () -> "RoInitialize -> " + hr(roInitHr));

        var classId = arena.allocate(WATCHER_CLASS.length() * 2L + 2);
        classId.setString(0, WATCHER_CLASS, StandardCharsets.UTF_16LE);
        var hstringSlot = arena.allocate(ADDRESS);
        var createStringHr = invoke(windowsCreateString, classId, WATCHER_CLASS.length(), hstringSlot);
        LOG.log(Level.TRACE, () -> "WindowsCreateString -> " + hr(createStringHr));
        if (createStringHr != S_OK) {
            var failure = new PasskeyFailedException("WindowsCreateString failed for the advertisement watcher");
            LOG.log(Level.ERROR, "WindowsCreateString failed for the advertisement watcher", failure);
            throw failure;
        }
        var inspectableSlot = arena.allocate(ADDRESS);
        var activateHr = invoke(roActivateInstance, hstringSlot.get(ADDRESS, 0), inspectableSlot);
        LOG.log(Level.DEBUG, () -> "RoActivateInstance -> " + hr(activateHr));
        if (activateHr != S_OK) {
            var failure = new PasskeyFailedException("could not activate the Bluetooth advertisement watcher (" + hr(activateHr) + ")");
            LOG.log(Level.ERROR, "could not activate the Bluetooth advertisement watcher", failure);
            throw failure;
        }
        var inspectable = inspectableSlot.get(ADDRESS, 0);

        var watcher = queryInterface(arena, inspectable, IID_IWATCHER);
        release(inspectable);
        LOG.log(Level.DEBUG, () -> "QI IBluetoothLEAdvertisementWatcher -> " + (watcher.address() == 0 ? "null" : "ok"));
        if (watcher.address() == 0) {
            var failure = new PasskeyFailedException("the activated object is not an IBluetoothLEAdvertisementWatcher");
            LOG.log(Level.ERROR, "the activated object is not an IBluetoothLEAdvertisementWatcher", failure);
            throw failure;
        }

        var session = new Session(matches, arena);
        LOG.log(Level.TRACE, () -> "computed handler IID (struct) = " + hex(session.handlerIid));
        var handler = buildHandler(arena, session);
        try {
            var scanningModeHr = hresult(watcher, WATCHER_PUT_SCANNING_MODE,
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT), SCANNING_MODE_ACTIVE);
            LOG.log(Level.TRACE, () -> "put_ScanningMode(Active) -> " + hr(scanningModeHr));
            var tokenSlot = arena.allocate(ValueLayout.JAVA_LONG);
            var addHr = hresult(watcher, WATCHER_ADD_RECEIVED,
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS), handler, tokenSlot);
            LOG.log(Level.TRACE, () -> "add_Received -> " + hr(addHr));
            if (addHr != S_OK) {
                var failure = new PasskeyFailedException("could not register the advertisement handler (" + hr(addHr) + ")");
                LOG.log(Level.ERROR, "could not register the advertisement handler", failure);
                throw failure;
            }
            var startHr = hresult(watcher, WATCHER_START, FunctionDescriptor.of(JAVA_INT, ADDRESS));
            LOG.log(Level.TRACE, () -> "Start -> " + hr(startHr));
            if (startHr != S_OK) {
                var failure = new PasskeyFailedException("could not start the advertisement watcher (" + hr(startHr) + ")");
                LOG.log(Level.ERROR, "could not start the advertisement watcher", failure);
                throw failure;
            }
            LOG.log(Level.DEBUG, () -> "watcher started; waiting up to " + timeout.toMillis() + "ms for the phone's advertisement");

            var statusSlot = arena.allocate(JAVA_INT);
            var deadline = System.nanoTime() + timeout.toNanos();
            while (!session.latch.await(500, TimeUnit.MILLISECONDS)) {
                if (hresult(watcher, WATCHER_GET_STATUS, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS), statusSlot) == S_OK
                        && statusSlot.get(JAVA_INT, 0) == WATCHER_STATUS_ABORTED) {
                    var aborted = new PasskeyUnavailableException(
                            "the Bluetooth advertisement watcher aborted (is Bluetooth turned on and an adapter present?)");
                    LOG.log(Level.WARNING, "the Bluetooth advertisement watcher reported status Aborted", aborted);
                    throw aborted;
                }
                if (System.nanoTime() >= deadline) {
                    LOG.log(Level.DEBUG, "no nearby device advertised over Bluetooth before the deadline");
                    throw new PasskeyTimedOutException("no nearby device advertised over Bluetooth in time");
                }
            }
            return session.found.get();
        } finally {
            LOG.log(Level.DEBUG, "stopping the advertisement watcher");
            hresult(watcher, WATCHER_STOP, FunctionDescriptor.of(JAVA_INT, ADDRESS));
            release(watcher);
        }
    }

    /**
     * Builds the {@code ITypedEventHandler} COM object: an 8-byte object pointing at a 4-slot vtable of upcall
     * stubs (QueryInterface, AddRef, Release, Invoke) bound to {@code session}.
     */
    private static MemorySegment buildHandler(Arena arena, Session session) {
        try {
            var lookup = MethodHandles.lookup();
            var vtable = arena.allocate(ADDRESS.byteSize() * 4);
            vtable.setAtIndex(ADDRESS, 0, LINKER.upcallStub(lookup.bind(session, "queryInterface",
                    MethodType.methodType(int.class, MemorySegment.class, MemorySegment.class, MemorySegment.class)),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS), arena));
            vtable.setAtIndex(ADDRESS, 1, LINKER.upcallStub(lookup.bind(session, "addRef",
                    MethodType.methodType(int.class, MemorySegment.class)),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS), arena));
            vtable.setAtIndex(ADDRESS, 2, LINKER.upcallStub(lookup.bind(session, "release",
                    MethodType.methodType(int.class, MemorySegment.class)),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS), arena));
            vtable.setAtIndex(ADDRESS, 3, LINKER.upcallStub(lookup.bind(session, "invoke",
                    MethodType.methodType(int.class, MemorySegment.class, MemorySegment.class, MemorySegment.class)),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS), arena));
            var object = arena.allocate(ADDRESS.byteSize());
            object.set(ADDRESS, 0, vtable);
            session.object = object;
            return object;
        } catch (ReflectiveOperationException exception) {
            throw new IllegalStateException("could not bind the advertisement-handler upcalls", exception);
        }
    }

    /**
     * The per-scan state the COM handler's upcalls are bound to.
     */
    private static final class Session {
        private final Predicate<byte[]> matches;
        private final Arena arena;
        private final AtomicReference<byte[]> found = new AtomicReference<>();
        private final CountDownLatch latch = new CountDownLatch(1);
        private final byte[] unknownIid = guidBytes(IID_IUNKNOWN);
        private final byte[] agileIid = guidBytes(IID_IAGILE_OBJECT);
        private final byte[] handlerIid = parameterizedIidBytes(RECEIVED_HANDLER_SIGNATURE);
        private MemorySegment object;

        private Session(Predicate<byte[]> matches, Arena arena) {
            this.matches = matches;
            this.arena = arena;
        }

        int queryInterface(MemorySegment self, MemorySegment riid, MemorySegment ppv) {
            try {
                var requested = riid.reinterpret(16).toArray(JAVA_BYTE);
                var match = Arrays.equals(requested, unknownIid) || Arrays.equals(requested, agileIid)
                        || Arrays.equals(requested, handlerIid);
                LOG.log(Level.TRACE, () -> "handler QueryInterface(" + hex(requested) + ") -> " + (match ? "S_OK" : "E_NOINTERFACE"));
                if (match) {
                    ppv.reinterpret(ADDRESS.byteSize()).set(ADDRESS, 0, object);
                    return S_OK;
                }
                ppv.reinterpret(ADDRESS.byteSize()).set(ADDRESS, 0, MemorySegment.NULL);
                return E_NOINTERFACE;
            } catch (Throwable throwable) {
                return E_NOINTERFACE;
            }
        }

        int addRef(MemorySegment self) {
            return 1;
        }

        int release(MemorySegment self) {
            return 1;
        }

        int invoke(MemorySegment self, MemorySegment sender, MemorySegment args) {
            try {
                LOG.log(Level.TRACE, "Received callback fired");
                if (found.get() == null && args.address() != 0) {
                    var advert = extractAdvert(arena, args, matches);
                    if (advert != null && found.compareAndSet(null, advert)) {
                        LOG.log(Level.DEBUG, "matched a caBLE advertisement; signalling the ceremony");
                        latch.countDown();
                    }
                }
            } catch (Throwable ignored) {
                // never let an exception cross back into COM
            }
            return S_OK;
        }
    }

    /**
     * Walks a received advertisement's data sections for a 20-byte value that {@code matches} authenticates.
     */
    private static byte[] extractAdvert(Arena outer, MemorySegment args, Predicate<byte[]> matches) {
        try (var arena = Arena.ofConfined()) {
            var advertisement = out(arena, args, ARGS_GET_ADVERTISEMENT);
            if (advertisement.address() == 0) {
                return null;
            }
            try {
                var sections = out(arena, advertisement, ADVERTISEMENT_GET_DATA_SECTIONS);
                if (sections.address() == 0) {
                    LOG.log(Level.TRACE, "  no data sections");
                    return null;
                }
                try {
                    var sizeSlot = arena.allocate(JAVA_INT);
                    if (hresult(sections, VECTOR_GET_SIZE, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS), sizeSlot) != S_OK) {
                        return null;
                    }
                    var size = sizeSlot.get(JAVA_INT, 0);
                    LOG.log(Level.TRACE, () -> "  advertisement has " + size + " data section(s)");
                    for (var i = 0; i < size; i++) {
                        var itemSlot = arena.allocate(ADDRESS);
                        if (hresult(sections, VECTOR_GET_AT, FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS), i, itemSlot) != S_OK) {
                            continue;
                        }
                        var section = itemSlot.get(ADDRESS, 0);
                        if (section.address() == 0) {
                            continue;
                        }
                        try {
                            var advert = matchSection(arena, section, matches);
                            if (advert != null) {
                                return advert;
                            }
                        } finally {
                            release(section);
                        }
                    }
                    return null;
                } finally {
                    release(sections);
                }
            } finally {
                release(advertisement);
            }
        }
    }

    /**
     * Reads one data section and offers plausible 20-byte windows to {@code matches} (which authenticates each
     * cryptographically, so wrong guesses are simply rejected): the whole payload, the bytes after a 16-bit or
     * 128-bit service UUID, and the trailing 20 bytes.
     */
    private static byte[] matchSection(Arena arena, MemorySegment section, Predicate<byte[]> matches) {
        var typeSlot = arena.allocate(JAVA_BYTE);
        var type = hresult(section, SECTION_GET_DATA_TYPE, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS), typeSlot) == S_OK
                ? (typeSlot.get(JAVA_BYTE, 0) & 0xFF) : -1;
        var bytes = readSectionBytes(arena, section);
        if (bytes == null) {
            return null;
        }
        LOG.log(Level.TRACE, () -> "  section type=0x" + Integer.toHexString(type) + " len=" + bytes.length + " data=" + hex(bytes));
        var size = HybridCrypto.ADVERT_SIZE;
        for (var offset : new int[]{0, 2, 16}) {
            if (bytes.length - offset == size) {
                var candidate = Arrays.copyOfRange(bytes, offset, offset + size);
                if (matches.test(candidate)) {
                    return candidate;
                }
            }
        }
        if (bytes.length > size) {
            var trailing = Arrays.copyOfRange(bytes, bytes.length - size, bytes.length);
            if (matches.test(trailing)) {
                return trailing;
            }
        }
        return null;
    }

    /**
     * Reads a data section's {@code IBuffer} into a byte array.
     */
    private static byte[] readSectionBytes(Arena arena, MemorySegment section) {
        var buffer = out(arena, section, SECTION_GET_DATA);
        if (buffer.address() == 0) {
            return null;
        }
        try {
            var lengthSlot = arena.allocate(JAVA_INT);
            if (hresult(buffer, BUFFER_GET_LENGTH, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS), lengthSlot) != S_OK) {
                return null;
            }
            var length = lengthSlot.get(JAVA_INT, 0);
            if (length <= 0 || length > 64) {
                return null;
            }
            var byteAccess = queryInterface(arena, buffer, IID_IBUFFER_BYTE_ACCESS);
            if (byteAccess.address() == 0) {
                return null;
            }
            try {
                var dataSlot = arena.allocate(ADDRESS);
                if (hresult(byteAccess, BYTE_ACCESS_BUFFER, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS), dataSlot) != S_OK) {
                    return null;
                }
                var data = dataSlot.get(ADDRESS, 0);
                if (data.address() == 0) {
                    return null;
                }
                return data.reinterpret(length).toArray(JAVA_BYTE);
            } finally {
                release(byteAccess);
            }
        } finally {
            release(buffer);
        }
    }

    private static String hr(int hresult) {
        return "0x" + Integer.toHexString(hresult);
    }

    private static String hex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }

    /**
     * Calls a COM method returning an object through a trailing out-parameter, returning the object (or NULL).
     */
    private static MemorySegment out(Arena arena, MemorySegment iface, int slot) {
        var outSlot = arena.allocate(ADDRESS);
        if (hresult(iface, slot, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS), outSlot) != S_OK) {
            return MemorySegment.NULL;
        }
        return outSlot.get(ADDRESS, 0);
    }

    private static MemorySegment queryInterface(Arena arena, MemorySegment iface, String iid) {
        var outSlot = arena.allocate(ADDRESS);
        if (hresult(iface, QUERY_INTERFACE, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS),
                guid(arena, iid), outSlot) != S_OK) {
            return MemorySegment.NULL;
        }
        return outSlot.get(ADDRESS, 0);
    }

    private static void release(MemorySegment iface) {
        if (iface.address() != 0) {
            hresult(iface, RELEASE, FunctionDescriptor.of(JAVA_INT, ADDRESS));
        }
    }

    /**
     * Invokes vtable method {@code slot} of {@code iface} (which is passed as the hidden {@code this}).
     */
    private static int hresult(MemorySegment iface, int slot, FunctionDescriptor descriptor, Object... args) {
        var vtable = iface.reinterpret(ADDRESS.byteSize()).get(ADDRESS, 0);
        var function = vtable.reinterpret((slot + 1L) * ADDRESS.byteSize()).getAtIndex(ADDRESS, slot);
        var handle = LINKER.downcallHandle(function, descriptor);
        var all = new Object[args.length + 1];
        all[0] = iface;
        System.arraycopy(args, 0, all, 1, args.length);
        try {
            return (int) handle.invokeWithArguments(all);
        } catch (Throwable throwable) {
            throw new IllegalStateException("COM call failed", throwable);
        }
    }

    private static MethodHandle handle(SymbolLookup lookup, String name, FunctionDescriptor descriptor) {
        return LINKER.downcallHandle(lookup.findOrThrow(name), descriptor);
    }

    private static int invoke(MethodHandle handle, Object... args) {
        try {
            return (int) handle.invokeWithArguments(args);
        } catch (Throwable throwable) {
            throw new IllegalStateException("runtime call failed", throwable);
        }
    }

    private static MemorySegment guid(Arena arena, String iid) {
        return arena.allocateFrom(JAVA_BYTE, guidBytes(iid));
    }

    /**
     * Parses a canonical GUID string into its 16-byte Windows struct layout (Data1/2/3 little-endian, Data4 as-is).
     */
    public static byte[] guidBytes(String iid) {
        var hex = iid.replace("-", "");
        var raw = new byte[16];
        for (var i = 0; i < 16; i++) {
            raw[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return toStructLayout(raw);
    }

    /**
     * The parameterized-type instance IID for a WinRT type signature: RFC 4122 v5 over the pinterface namespace,
     * returned in the 16-byte Windows struct layout.
     */
    public static byte[] parameterizedIidBytes(String signature) {
        var namespace = new byte[16];
        var hex = PINTERFACE_NAMESPACE.replace("-", "");
        for (var i = 0; i < 16; i++) {
            namespace[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return toStructLayout(uuidV5(namespace, signature.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * RFC 4122 name-based (v5, SHA-1) UUID, returned in canonical big-endian field order.
     */
    public static byte[] uuidV5(byte[] namespace, byte[] name) {
        try {
            var sha1 = MessageDigest.getInstance(SHA_1);
            sha1.update(namespace);
            sha1.update(name);
            var digest = sha1.digest();
            var uuid = Arrays.copyOf(digest, 16);
            uuid[6] = (byte) ((uuid[6] & 0x0F) | 0x50); // version 5
            uuid[8] = (byte) ((uuid[8] & 0x3F) | 0x80); // RFC 4122 variant
            return uuid;
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-1 is unavailable", exception);
        }
    }

    /**
     * Converts a canonical big-endian GUID to the Windows struct layout, byte-swapping Data1 (4), Data2 (2), and
     * Data3 (2); Data4 (the trailing 8 bytes) is unchanged.
     */
    private static byte[] toStructLayout(byte[] canonical) {
        var out = new byte[16];
        out[0] = canonical[3];
        out[1] = canonical[2];
        out[2] = canonical[1];
        out[3] = canonical[0];
        out[4] = canonical[5];
        out[5] = canonical[4];
        out[6] = canonical[7];
        out[7] = canonical[6];
        System.arraycopy(canonical, 8, out, 8, 8);
        return out;
    }
}
