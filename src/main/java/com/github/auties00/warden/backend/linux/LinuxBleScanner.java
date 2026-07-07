package com.github.auties00.warden.backend.linux;
import com.github.auties00.warden.hybrid.HybridBleScanner;
import com.github.auties00.warden.hybrid.crypto.HybridCrypto;

import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import com.github.auties00.warden.exception.PasskeyUnavailableException;
import com.github.auties00.warden.backend.linux.bindings.Dbus;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.time.Duration;
import java.util.HexFormat;
import java.util.function.Predicate;

/**
 * Watches for the caBLE Bluetooth advertisement on Linux through BlueZ's D-Bus interface (via {@link Dbus},
 * {@code libdbus}), which needs no elevated privileges and coexists with the running {@code bluetoothd}.
 *
 * <p>It calls {@code org.bluez.Adapter1.StartDiscovery} on {@code /org/bluez/hci0}, then polls
 * {@code ObjectManager.GetManagedObjects} and walks the reply ({@code a{oa{sa{sv}}}}) for any
 * {@code org.bluez.Device1} whose {@code ServiceData} carries a 20-byte value (phones use the caBLE UUID
 * {@code 0xFDE2} or {@code 0xFFF9}), offering each to {@code matches}, which authenticates it cryptographically,
 * until one is accepted or the timeout elapses.
 *
 * @implNote The D-Bus structs are treated as opaque fixed-size buffers ({@code DBusError}, {@code DBusMessageIter})
 * rather than generated struct classes; the offsets used ({@code DBusError.message} at 8) match the {@code libdbus}
 * ABI on LP64. The adapter path is fixed to {@code hci0}.
 */
public final class LinuxBleScanner implements HybridBleScanner {
    private static final System.Logger LOG = Log.get(LinuxBleScanner.class);

    private static final String BLUEZ = "org.bluez";
    private static final String ADAPTER_PATH = "/org/bluez/hci0";
    private static final String ADAPTER_IFACE = "org.bluez.Adapter1";
    private static final String DEVICE_IFACE = "org.bluez.Device1";
    private static final String OBJECT_MANAGER_IFACE = "org.freedesktop.DBus.ObjectManager";

    private static final int SEND_TIMEOUT_MILLIS = 2000;
    private static final long POLL_INTERVAL_MILLIS = 300;

    private static final int TYPE_ARRAY = 'a';
    private static final int TYPE_DICT_ENTRY = 'e';
    private static final int TYPE_VARIANT = 'v';
    private static final int TYPE_BYTE = 'y';
    private static final int TYPE_BOOLEAN = 'b';

    private static final long DBUS_ERROR_SIZE = 64;
    private static final long DBUS_MESSAGE_ITER_SIZE = 128;
    private static final long DBUS_ERROR_MESSAGE_OFFSET = 8;

    @Override
    public byte[] awaitAdvertisement(Predicate<byte[]> matches, Duration timeout)
            throws PasskeyException, InterruptedException {
        LOG.log(Level.INFO, () -> "Scanning for a caBLE Bluetooth advertisement (timeout=" + timeout + ")");
        try (var arena = Arena.ofConfined()) {
            var error = arena.allocate(DBUS_ERROR_SIZE);
            Dbus.dbus_error_init(error);
            LOG.log(Level.TRACE, "dbus_bus_get(DBUS_BUS_SYSTEM)");
            var connection = Dbus.dbus_bus_get(Dbus.DBUS_BUS_SYSTEM(), error);
            if (connection.address() == 0) {
                var detail = errorText(error);
                Dbus.dbus_error_free(error);
                var failure = new PasskeyFailedException("could not connect to the system D-Bus: " + detail);
                LOG.log(Level.ERROR, "could not connect to the system D-Bus: " + detail, failure);
                throw failure;
            }
            LOG.log(Level.DEBUG, "connected to the system D-Bus");

            checkAdapterAvailable(connection);
            LOG.log(Level.DEBUG, "calling Adapter1.StartDiscovery on " + ADAPTER_PATH);
            callVoidMethod(arena, connection, ADAPTER_PATH, ADAPTER_IFACE, "StartDiscovery");
            try {
                var deadline = System.nanoTime() + timeout.toNanos();
                while (System.nanoTime() < deadline) {
                    if (Thread.interrupted()) {
                        throw new InterruptedException();
                    }
                    LOG.log(Level.TRACE, "polling GetManagedObjects for a caBLE advertisement");
                    var advert = poll(connection, matches);
                    if (advert != null) {
                        LOG.log(Level.DEBUG, "caBLE advertisement matched; ending scan");
                        return advert;
                    }
                    Thread.sleep(POLL_INTERVAL_MILLIS);
                }
                LOG.log(Level.DEBUG, "no caBLE advertisement seen before the timeout elapsed");
                throw new PasskeyTimedOutException("no nearby device advertised over Bluetooth in time");
            } finally {
                LOG.log(Level.DEBUG, "calling Adapter1.StopDiscovery on " + ADAPTER_PATH);
                callVoidMethod(arena, connection, ADAPTER_PATH, ADAPTER_IFACE, "StopDiscovery");
            }
        }
    }

    /**
     * Fails fast when there is no usable Bluetooth adapter (none present, or present but powered off), rather
     * than scanning uselessly until the timeout. Best-effort: if the check itself cannot be made, the scan
     * proceeds anyway.
     */
    private static void checkAdapterAvailable(MemorySegment connection) throws PasskeyException {
        try (var arena = Arena.ofConfined()) {
            var message = Dbus.dbus_message_new_method_call(cString(arena, BLUEZ), cString(arena, "/"),
                    cString(arena, OBJECT_MANAGER_IFACE), cString(arena, "GetManagedObjects"));
            if (message.address() == 0) {
                return;
            }
            var error = arena.allocate(DBUS_ERROR_SIZE);
            Dbus.dbus_error_init(error);
            LOG.log(Level.TRACE, "dbus_connection_send_with_reply_and_block(GetManagedObjects) for the adapter preflight");
            var reply = Dbus.dbus_connection_send_with_reply_and_block(connection, message, SEND_TIMEOUT_MILLIS, error);
            Dbus.dbus_message_unref(message);
            Dbus.dbus_error_free(error);
            if (reply.address() == 0) {
                LOG.log(Level.TRACE, "adapter preflight got no reply; proceeding with the scan anyway");
                return;
            }
            try {
                var powered = findAdapterPowered(arena, reply);
                LOG.log(Level.DEBUG, () -> "adapter preflight result: powered=" + powered);
                if (powered == null) {
                    var failure = new PasskeyUnavailableException("no Bluetooth adapter is available");
                    LOG.log(Level.WARNING, "no Bluetooth adapter is available", failure);
                    throw failure;
                }
                if (!powered) {
                    var failure = new PasskeyUnavailableException("Bluetooth is powered off");
                    LOG.log(Level.WARNING, "Bluetooth is powered off", failure);
                    throw failure;
                }
            } finally {
                Dbus.dbus_message_unref(reply);
            }
        }
    }

    /**
     * Walks the managed objects for an {@code org.bluez.Adapter1}: returns {@code TRUE} if a powered one exists,
     * {@code FALSE} if one exists but is powered off, or {@code null} if there is no adapter at all.
     */
    private static Boolean findAdapterPowered(Arena arena, MemorySegment reply) {
        var top = iterator(arena);
        if (Dbus.dbus_message_iter_init(reply, top) == 0 || argType(top) != TYPE_ARRAY) {
            return null;
        }
        var objects = iterator(arena);
        Dbus.dbus_message_iter_recurse(top, objects);
        Boolean result = null;
        while (argType(objects) == TYPE_DICT_ENTRY) {
            var objectEntry = iterator(arena);
            Dbus.dbus_message_iter_recurse(objects, objectEntry);
            Dbus.dbus_message_iter_next(objectEntry); // skip the object path
            if (argType(objectEntry) == TYPE_ARRAY) {
                var interfaces = iterator(arena);
                Dbus.dbus_message_iter_recurse(objectEntry, interfaces);
                while (argType(interfaces) == TYPE_DICT_ENTRY) {
                    var entry = iterator(arena);
                    Dbus.dbus_message_iter_recurse(interfaces, entry);
                    var name = readString(arena, entry);
                    Dbus.dbus_message_iter_next(entry);
                    if (ADAPTER_IFACE.equals(name) && argType(entry) == TYPE_ARRAY) {
                        var powered = readPowered(arena, entry);
                        if (Boolean.TRUE.equals(powered)) {
                            return Boolean.TRUE;
                        }
                        result = Boolean.FALSE;
                    }
                    Dbus.dbus_message_iter_next(interfaces);
                }
            }
            Dbus.dbus_message_iter_next(objects);
        }
        return result;
    }

    /**
     * Reads the {@code Powered} boolean from an {@code Adapter1} {@code a{sv}} property dict, or {@code null}.
     */
    private static Boolean readPowered(Arena arena, MemorySegment propertyArray) {
        var properties = iterator(arena);
        Dbus.dbus_message_iter_recurse(propertyArray, properties);
        while (argType(properties) == TYPE_DICT_ENTRY) {
            var entry = iterator(arena);
            Dbus.dbus_message_iter_recurse(properties, entry);
            var name = readString(arena, entry);
            Dbus.dbus_message_iter_next(entry);
            if ("Powered".equals(name) && argType(entry) == TYPE_VARIANT) {
                var inner = iterator(arena);
                Dbus.dbus_message_iter_recurse(entry, inner);
                if (argType(inner) != TYPE_BOOLEAN) {
                    return null;
                }
                var slot = arena.allocate(ValueLayout.JAVA_INT);
                Dbus.dbus_message_iter_get_basic(inner, slot);
                return slot.get(ValueLayout.JAVA_INT, 0) != 0;
            }
            Dbus.dbus_message_iter_next(properties);
        }
        return null;
    }

    /**
     * Runs one {@code GetManagedObjects} sweep, returning a matching 20-byte advert or {@code null}.
     */
    private static byte[] poll(MemorySegment connection, Predicate<byte[]> matches) {
        try (var arena = Arena.ofConfined()) {
            var message = Dbus.dbus_message_new_method_call(cString(arena, BLUEZ), cString(arena, "/"),
                    cString(arena, OBJECT_MANAGER_IFACE), cString(arena, "GetManagedObjects"));
            if (message.address() == 0) {
                return null;
            }
            var error = arena.allocate(DBUS_ERROR_SIZE);
            Dbus.dbus_error_init(error);
            LOG.log(Level.TRACE, "dbus_connection_send_with_reply_and_block(GetManagedObjects)");
            var reply = Dbus.dbus_connection_send_with_reply_and_block(connection, message, SEND_TIMEOUT_MILLIS, error);
            Dbus.dbus_message_unref(message);
            Dbus.dbus_error_free(error);
            if (reply.address() == 0) {
                LOG.log(Level.TRACE, "GetManagedObjects returned no reply this poll");
                return null;
            }
            try {
                return parseManagedObjects(arena, reply, matches);
            } finally {
                Dbus.dbus_message_unref(reply);
            }
        }
    }

    /**
     * Walks {@code a{oa{sa{sv}}}}: each object entry is a path plus an interface dict.
     */
    private static byte[] parseManagedObjects(Arena arena, MemorySegment reply, Predicate<byte[]> matches) {
        var top = iterator(arena);
        if (Dbus.dbus_message_iter_init(reply, top) == 0 || argType(top) != TYPE_ARRAY) {
            return null;
        }
        LOG.log(Level.TRACE, "walking managed objects (a{oa{sa{sv}}}) for org.bluez.Device1 ServiceData");
        var objects = iterator(arena);
        Dbus.dbus_message_iter_recurse(top, objects);
        while (argType(objects) == TYPE_DICT_ENTRY) {
            var objectEntry = iterator(arena);
            Dbus.dbus_message_iter_recurse(objects, objectEntry);
            Dbus.dbus_message_iter_next(objectEntry); // skip the object path, move to the interface dict
            if (argType(objectEntry) == TYPE_ARRAY) {
                var advert = parseInterfaces(arena, objectEntry, matches);
                if (advert != null) {
                    return advert;
                }
            }
            Dbus.dbus_message_iter_next(objects);
        }
        return null;
    }

    /**
     * Walks {@code a{sa{sv}}}: each entry is an interface name plus its property dict; only {@code Device1} matters.
     */
    private static byte[] parseInterfaces(Arena arena, MemorySegment interfaceArray, Predicate<byte[]> matches) {
        var interfaces = iterator(arena);
        Dbus.dbus_message_iter_recurse(interfaceArray, interfaces);
        while (argType(interfaces) == TYPE_DICT_ENTRY) {
            var entry = iterator(arena);
            Dbus.dbus_message_iter_recurse(interfaces, entry);
            var name = readString(arena, entry);
            Dbus.dbus_message_iter_next(entry); // move to the property dict
            if (DEVICE_IFACE.equals(name) && argType(entry) == TYPE_ARRAY) {
                LOG.log(Level.TRACE, "found org.bluez.Device1 interface; scanning its properties");
                var advert = parseProperties(arena, entry, matches);
                if (advert != null) {
                    return advert;
                }
            }
            Dbus.dbus_message_iter_next(interfaces);
        }
        return null;
    }

    /**
     * Walks {@code a{sv}} properties looking for {@code ServiceData}.
     */
    private static byte[] parseProperties(Arena arena, MemorySegment propertyArray, Predicate<byte[]> matches) {
        var properties = iterator(arena);
        Dbus.dbus_message_iter_recurse(propertyArray, properties);
        while (argType(properties) == TYPE_DICT_ENTRY) {
            var entry = iterator(arena);
            Dbus.dbus_message_iter_recurse(properties, entry);
            var name = readString(arena, entry);
            Dbus.dbus_message_iter_next(entry); // move to the variant value
            if ("ServiceData".equals(name)) {
                var advert = parseServiceData(arena, entry, matches);
                if (advert != null) {
                    return advert;
                }
            }
            Dbus.dbus_message_iter_next(properties);
        }
        return null;
    }

    /**
     * Unwraps the {@code ServiceData} variant ({@code a{sv}} of UUID → byte array) and matches the caBLE entry.
     */
    private static byte[] parseServiceData(Arena arena, MemorySegment variant, Predicate<byte[]> matches) {
        var value = iterator(arena);
        Dbus.dbus_message_iter_recurse(variant, value);
        if (argType(value) != TYPE_ARRAY) {
            return null;
        }
        var entries = iterator(arena);
        Dbus.dbus_message_iter_recurse(value, entries);
        while (argType(entries) == TYPE_DICT_ENTRY) {
            var entry = iterator(arena);
            Dbus.dbus_message_iter_recurse(entries, entry);
            Dbus.dbus_message_iter_next(entry); // skip the UUID key, move to the byte-array value
            var bytes = readByteArray(arena, entry);
            if (bytes != null) {
                LOG.log(Level.TRACE, () -> "discovered ServiceData value (" + bytes.length + " bytes): "
                        + HexFormat.of().formatHex(bytes));
            }
            // Any service-data UUID whose value authenticates is ours (phones use 0xFDE2 or 0xFFF9), so let the
            // cryptographic check in matches() decide rather than filtering by UUID.
            if (bytes != null && bytes.length == HybridCrypto.ADVERT_SIZE && matches.test(bytes)) {
                return bytes;
            }
            Dbus.dbus_message_iter_next(entries);
        }
        return null;
    }

    /**
     * Reads a {@code variant<ay>} as a byte array, or {@code null} when it is not one.
     */
    private static byte[] readByteArray(Arena arena, MemorySegment variant) {
        if (argType(variant) != TYPE_VARIANT) {
            return null;
        }
        var array = iterator(arena);
        Dbus.dbus_message_iter_recurse(variant, array);
        if (argType(array) != TYPE_ARRAY) {
            return null;
        }
        var elements = iterator(arena);
        Dbus.dbus_message_iter_recurse(array, elements);
        if (argType(elements) != TYPE_BYTE) {
            return null;
        }
        var valueSlot = arena.allocate(ValueLayout.ADDRESS);
        var countSlot = arena.allocate(ValueLayout.JAVA_INT);
        Dbus.dbus_message_iter_get_fixed_array(elements, valueSlot, countSlot);
        var count = countSlot.get(ValueLayout.JAVA_INT, 0);
        var pointer = valueSlot.get(ValueLayout.ADDRESS, 0);
        if (count <= 0 || pointer.address() == 0) {
            return null;
        }
        return pointer.reinterpret(count).toArray(ValueLayout.JAVA_BYTE);
    }

    private static void callVoidMethod(Arena arena, MemorySegment connection, String path, String iface, String method) {
        var message = Dbus.dbus_message_new_method_call(cString(arena, BLUEZ), cString(arena, path),
                cString(arena, iface), cString(arena, method));
        if (message.address() == 0) {
            return;
        }
        var error = arena.allocate(DBUS_ERROR_SIZE);
        Dbus.dbus_error_init(error);
        var reply = Dbus.dbus_connection_send_with_reply_and_block(connection, message, SEND_TIMEOUT_MILLIS, error);
        Dbus.dbus_message_unref(message);
        if (reply.address() != 0) {
            Dbus.dbus_message_unref(reply);
        }
        Dbus.dbus_error_free(error);
    }

    private static MemorySegment iterator(Arena arena) {
        return arena.allocate(DBUS_MESSAGE_ITER_SIZE);
    }

    private static int argType(MemorySegment iterator) {
        return Dbus.dbus_message_iter_get_arg_type(iterator);
    }

    private static String readString(Arena arena, MemorySegment iterator) {
        var slot = arena.allocate(ValueLayout.ADDRESS);
        Dbus.dbus_message_iter_get_basic(iterator, slot);
        var pointer = slot.get(ValueLayout.ADDRESS, 0);
        if (pointer.address() == 0) {
            return null;
        }
        return pointer.reinterpret(Long.MAX_VALUE).getString(0);
    }

    private static String errorText(MemorySegment error) {
        try {
            var message = error.get(ValueLayout.ADDRESS, DBUS_ERROR_MESSAGE_OFFSET);
            if (message.address() != 0) {
                return message.reinterpret(Long.MAX_VALUE).getString(0);
            }
        } catch (RuntimeException ignored) {
            // fall through
        }
        return "unknown error";
    }

    private static MemorySegment cString(Arena arena, String value) {
        return arena.allocateFrom(value);
    }
}
