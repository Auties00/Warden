package com.github.auties00.warden.backend.macos;
import com.github.auties00.warden.webauthn.ClientData;
import com.github.auties00.warden.webauthn.Ctap2;
import com.github.auties00.warden.webauthn.Ctap2GetAssertionRequest;
import com.github.auties00.warden.webauthn.Ctap2GetAssertionResponse;

import com.github.auties00.warden.Authenticator;
import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNoCredentialException;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import com.github.auties00.warden.UserVerification;
import com.github.auties00.warden.backend.macos.bindings.IoKit;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HexFormat;
import java.util.List;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Reaches roaming FIDO2 security keys on macOS by speaking CTAP over IOKit HID (usage page {@code 0xF1D0}),
 * with no third-party dependency and no associated-domains entitlement.
 *
 * <p>This is the hand-written layer over the jextract-generated {@link IoKit} raw bindings. {@link #enumerate()}
 * lists the connected keys through {@code IOHIDManager}; {@link #assertAgainst} runs the CTAPHID transport
 * (channel init, 64-byte report framing pumped on a CoreFoundation run loop) and the CTAP2
 * {@code authenticatorGetAssertion} ceremony against a chosen key, mapping the CBOR response to a
 * {@link PasskeyAssertion}.
 *
 * @implNote The key enforces its own user gesture (touch, PIN, biometric). This backend passes no client PIN,
 * so {@link UserVerification#REQUIRED} only succeeds on keys with a built-in verifier; PRF (hmac-secret) is not
 * wired. Ceremonies run sequentially, so the in-flight report queue is a single static holder.
 */
public final class MacosSecurityKeys {
    private static final System.Logger LOG = Log.get(MacosSecurityKeys.class);

    /**
     * Prefix marking an {@link Authenticator#handle()} produced here (a security key). The rest of the handle is
     * the device's {@code LocationID} in hex, stable within a session, which {@code getAssertion} uses to re-find
     * the device by re-enumerating.
     */
    public static final String HANDLE_PREFIX = "iokit:";

    /**
     * The FIDO/CTAP HID usage page. Matching only this keeps the manager away from keyboards, so it never trips
     * the Input Monitoring privacy gate.
     */
    private static final int FIDO_USAGE_PAGE = 0xF1D0;

    /**
     * The FIDO HID report size and the CTAPHID commands (already OR-ed with the {@code 0x80} init-packet bit).
     */
    private static final int HID_REPORT_SIZE = 64;
    private static final byte[] BROADCAST_CID = {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
    private static final int CTAPHID_INIT = 0x86;
    private static final int CTAPHID_CBOR = 0x90;
    private static final int CTAPHID_KEEPALIVE = 0xBB;
    private static final int CTAPHID_ERROR = 0xBF;

    /**
     * The in-flight ceremony's received input reports, and the shared upcall stub backing the input callback.
     * Ceremonies run sequentially, so a single static holder suffices.
     */
    private static volatile Deque<byte[]> pendingReports;
    private static volatile MemorySegment inputReportStub;

    private MacosSecurityKeys() {
        throw new AssertionError("No instances");
    }

    /**
     * Enumerates the connected FIDO2 security keys, one {@link Authenticator} each.
     *
     * @return the connected keys, empty if none are connected or the HID manager is unavailable
     */
    public static List<Authenticator> enumerate() {
        LOG.log(Level.DEBUG, "Enumerating FIDO2 security keys via IOKit HID (usage page 0xF1D0)");
        try (var arena = Arena.ofConfined()) {
            var manager = IoKit.IOHIDManagerCreate(MemorySegment.NULL, IoKit.kIOHIDOptionsTypeNone());
            LOG.log(Level.TRACE, () -> "IOHIDManagerCreate -> 0x" + Long.toHexString(manager.address()));
            if (manager.address() == 0) {
                LOG.log(Level.DEBUG, "IOHIDManagerCreate returned null; no security keys enumerated");
                return List.of();
            }
            try {
                openMatching(arena, manager);
                var devices = IoKit.IOHIDManagerCopyDevices(manager);
                if (devices.address() == 0) {
                    LOG.log(Level.DEBUG, "IOHIDManagerCopyDevices returned null; no security keys connected");
                    return List.of();
                }
                try {
                    var found = readDevices(arena, devices);
                    LOG.log(Level.DEBUG, () -> "Enumerated " + found.size() + " FIDO2 security key(s)");
                    return found;
                } finally {
                    IoKit.CFRelease(devices);
                }
            } finally {
                IoKit.IOHIDManagerClose(manager, IoKit.kIOHIDOptionsTypeNone());
                IoKit.CFRelease(manager);
            }
        }
    }

    /**
     * Runs a CTAP2 {@code authenticatorGetAssertion} against the security key named by {@code handle}.
     *
     * @throws PasskeyException if the key is gone, the ceremony fails, or it does not produce an assertion
     */
    public static PasskeyAssertion assertAgainst(String handle, PasskeyRequest request, byte[] clientDataJson)
            throws PasskeyException {
        LOG.log(Level.DEBUG, () -> "Security-key assertion requested (handle=" + handle
                + ", rpId=" + request.relyingPartyId() + ")");
        var targetLocationId = parseLocationId(handle);
        var clientDataHash = ClientData.sha256(clientDataJson);
        try (var arena = Arena.ofConfined()) {
            var manager = IoKit.IOHIDManagerCreate(MemorySegment.NULL, IoKit.kIOHIDOptionsTypeNone());
            if (manager.address() == 0) {
                LOG.log(Level.ERROR, "IOHIDManagerCreate failed");
                throw new PasskeyFailedException("IOHIDManagerCreate failed");
            }
            try {
                openMatching(arena, manager);
                var devices = IoKit.IOHIDManagerCopyDevices(manager);
                if (devices.address() == 0) {
                    LOG.log(Level.WARNING, "No security key is connected");
                    throw new PasskeyNoCredentialException("no security key is connected");
                }
                try {
                    var device = findDevice(arena, devices, targetLocationId);
                    if (device == null || device.address() == 0) {
                        LOG.log(Level.WARNING, () -> "The chosen security key (locationId=0x"
                                + Integer.toHexString(targetLocationId) + ") is no longer connected");
                        throw new PasskeyNoCredentialException("the chosen security key is no longer connected");
                    }
                    LOG.log(Level.DEBUG, () -> "Using security key at locationId=0x" + Integer.toHexString(targetLocationId));
                    return runCeremony(arena, device, request, clientDataJson, clientDataHash);
                } finally {
                    IoKit.CFRelease(devices);
                }
            } finally {
                IoKit.IOHIDManagerClose(manager, IoKit.kIOHIDOptionsTypeNone());
                IoKit.CFRelease(manager);
            }
        }
    }

    /**
     * Matches the manager to the FIDO usage page and opens it.
     */
    private static void openMatching(Arena arena, MemorySegment manager) {
        LOG.log(Level.TRACE, () -> "IOHIDManagerSetDeviceMatching(usagePage=0x" + Integer.toHexString(FIDO_USAGE_PAGE)
                + ") + IOHIDManagerOpen");
        var matching = fidoMatchingDictionary(arena);
        IoKit.IOHIDManagerSetDeviceMatching(manager, matching);
        IoKit.CFRelease(matching);
        IoKit.IOHIDManagerOpen(manager, IoKit.kIOHIDOptionsTypeNone());
    }

    /**
     * Reads the product name and {@code LocationID} of each device in the set into an {@link Authenticator}.
     */
    private static List<Authenticator> readDevices(Arena arena, MemorySegment devices) {
        var count = IoKit.CFSetGetCount(devices);
        LOG.log(Level.TRACE, () -> "CFSetGetCount(devices) = " + count);
        if (count <= 0) {
            return List.of();
        }
        var values = arena.allocate(ADDRESS, count);
        IoKit.CFSetGetValues(devices, values);
        var productKey = cfString(arena, "Product");
        var locationKey = cfString(arena, "LocationID");
        try {
            var result = new ArrayList<Authenticator>();
            for (var i = 0L; i < count; i++) {
                var device = values.getAtIndex(ADDRESS, i);
                if (device.address() == 0) {
                    continue;
                }
                var locationId = cfNumberToInt(arena, IoKit.IOHIDDeviceGetProperty(device, locationKey), 0);
                var product = cfStringToJava(arena, IoKit.IOHIDDeviceGetProperty(device, productKey));
                LOG.log(Level.TRACE, () -> "HID device: product=\"" + product + "\", locationId=0x"
                        + Integer.toHexString(locationId));
                result.add(new Authenticator(
                        product == null || product.isBlank() ? "FIDO2 authenticator" : product,
                        HANDLE_PREFIX + Integer.toHexString(locationId)));
            }
            return List.copyOf(result);
        } finally {
            IoKit.CFRelease(productKey);
            IoKit.CFRelease(locationKey);
        }
    }

    /**
     * Finds the device in {@code devices} whose {@code LocationID} matches {@code targetLocationId}.
     */
    private static MemorySegment findDevice(Arena arena, MemorySegment devices, int targetLocationId) {
        LOG.log(Level.TRACE, () -> "findDevice(targetLocationId=0x" + Integer.toHexString(targetLocationId) + ")");
        var count = IoKit.CFSetGetCount(devices);
        if (count <= 0) {
            return null;
        }
        var values = arena.allocate(ADDRESS, count);
        IoKit.CFSetGetValues(devices, values);
        var locationKey = cfString(arena, "LocationID");
        try {
            for (var i = 0L; i < count; i++) {
                var device = values.getAtIndex(ADDRESS, i);
                if (device.address() != 0
                        && cfNumberToInt(arena, IoKit.IOHIDDeviceGetProperty(device, locationKey), 0) == targetLocationId) {
                    return device;
                }
            }
            return null;
        } finally {
            IoKit.CFRelease(locationKey);
        }
    }

    /**
     * Opens the device, schedules it on the run loop, runs CTAPHID init and the CBOR get-assertion, and closes.
     */
    private static PasskeyAssertion runCeremony(Arena arena, MemorySegment device, PasskeyRequest request,
                                                byte[] clientDataJson, byte[] clientDataHash) throws PasskeyException {
        LOG.log(Level.DEBUG, "Running CTAP2 authenticatorGetAssertion over CTAPHID");
        if (IoKit.IOHIDDeviceOpen(device, IoKit.kIOHIDOptionsTypeNone()) != IoKit.kIOReturnSuccess()) {
            LOG.log(Level.ERROR, "IOHIDDeviceOpen failed");
            throw new PasskeyFailedException("IOHIDDeviceOpen failed");
        }
        var runLoop = IoKit.CFRunLoopGetCurrent();
        var inputBuffer = arena.allocate(HID_REPORT_SIZE);
        pendingReports = new ArrayDeque<>();
        LOG.log(Level.TRACE, "Registering IOKit input-report callback and scheduling device on the run loop");
        IoKit.IOHIDDeviceRegisterInputReportCallback(device, inputBuffer, HID_REPORT_SIZE, inputReportStub(), MemorySegment.NULL);
        IoKit.IOHIDDeviceScheduleWithRunLoop(device, runLoop, IoKit.kCFRunLoopDefaultMode());
        try {
            var deadline = System.nanoTime() + request.timeout().toNanos();
            var channelId = init(arena, device, deadline);
            LOG.log(Level.TRACE, "Building CTAP2 authenticatorGetAssertion request (CBOR)");
            var getAssertion = new Ctap2GetAssertionRequest(request, clientDataHash).toByteArray();
            LOG.log(Level.TRACE, () -> "Sending CTAPHID_CBOR get-assertion (" + getAssertion.length + " CBOR bytes)");
            send(arena, device, channelId, CTAPHID_CBOR, getAssertion);
            var response = receive(channelId, deadline);
            LOG.log(Level.TRACE, () -> "Received CTAP response (" + response.length + " bytes)");
            if (response.length == 0) {
                LOG.log(Level.ERROR, "The authenticator returned an empty CTAP response");
                throw new PasskeyFailedException("the authenticator returned an empty CTAP response");
            }
            var status = response[0] & 0xFF;
            if (status != 0x00) {
                LOG.log(Level.ERROR, () -> "CTAP2 returned error status 0x" + Integer.toHexString(status));
                throw Ctap2.error(status);
            }
            LOG.log(Level.TRACE, "Parsing CTAP2 assertion response");
            var assertion = Ctap2GetAssertionResponse.decode(response, 1).toAssertion(request, clientDataJson);
            LOG.log(Level.DEBUG, "Security-key assertion obtained");
            return assertion;
        } finally {
            IoKit.IOHIDDeviceUnscheduleFromRunLoop(device, runLoop, IoKit.kCFRunLoopDefaultMode());
            IoKit.IOHIDDeviceClose(device, IoKit.kIOHIDOptionsTypeNone());
            pendingReports = null;
        }
    }

    /**
     * Runs {@code CTAPHID_INIT} on the broadcast channel and returns the allocated 4-byte channel id.
     */
    private static byte[] init(Arena arena, MemorySegment device, long deadline) throws PasskeyException {
        LOG.log(Level.TRACE, "Sending CTAPHID_INIT on the broadcast channel");
        var nonce = new byte[8];
        new SecureRandom().nextBytes(nonce);
        send(arena, device, BROADCAST_CID, CTAPHID_INIT, nonce);
        var payload = receiveFrom(BROADCAST_CID, deadline);
        if (payload.length < 17 || !Arrays.equals(payload, 0, 8, nonce, 0, nonce.length)) {
            LOG.log(Level.ERROR, () -> "Malformed CTAPHID_INIT response (" + payload.length + " bytes)");
            throw new PasskeyFailedException("malformed CTAPHID_INIT response");
        }
        var channelId = Arrays.copyOfRange(payload, 8, 12);
        LOG.log(Level.TRACE, () -> "CTAPHID_INIT established channel id " + HexFormat.of().formatHex(channelId));
        return channelId;
    }

    /**
     * Reads the reassembled reply on {@code channelId}, treating a leading error packet as a failure.
     */
    private static byte[] receive(byte[] channelId, long deadline) throws PasskeyException {
        return receiveFrom(channelId, deadline);
    }

    /**
     * Reassembles the next non-keepalive CTAPHID message on {@code channelId}, pumping the run loop until it
     * arrives or the deadline passes.
     */
    private static byte[] receiveFrom(byte[] channelId, long deadline) throws PasskeyException {
        return reassemble(channelId, () -> nextPacket(deadline));
    }

    /**
     * Reassembles one non-keepalive CTAPHID message on {@code channelId} from packets pulled from {@code source}
     * (the report queue in production; canned packets under test), following continuation packets, skipping
     * packets for other channels and keepalives, and raising on an error frame.
     */
    static byte[] reassemble(byte[] channelId, PacketSource source) throws PasskeyException {
        while (true) {
            var head = source.next();
            if (!sameChannel(head, channelId)) {
                continue;
            }
            var command = head[4] & 0xFF;
            if ((command & 0x80) == 0) {
                continue; // a stray continuation packet
            }
            var total = ((head[5] & 0xFF) << 8) | (head[6] & 0xFF);
            LOG.log(Level.TRACE, () -> "CTAPHID frame: command=0x" + Integer.toHexString(command)
                    + ", payload=" + total + " bytes");
            var payload = new byte[total];
            var copied = Math.min(total, HID_REPORT_SIZE - 7);
            System.arraycopy(head, 7, payload, 0, copied);
            while (copied < total) {
                var next = source.next();
                if (!sameChannel(next, channelId)) {
                    continue;
                }
                var take = Math.min(total - copied, HID_REPORT_SIZE - 5);
                System.arraycopy(next, 5, payload, copied, take);
                copied += take;
            }
            if (command == CTAPHID_KEEPALIVE) {
                LOG.log(Level.TRACE, "CTAPHID_KEEPALIVE; the key is still working, continuing to wait");
                continue; // the key is still working; keep waiting
            }
            if (command == CTAPHID_ERROR) {
                var code = payload.length > 0 ? payload[0] & 0xFF : 0;
                LOG.log(Level.ERROR, () -> "CTAPHID error 0x" + Integer.toHexString(code));
                throw new PasskeyFailedException("CTAPHID error 0x" + Integer.toHexString(code));
            }
            return payload;
        }
    }

    /**
     * Supplies the next 64-byte CTAPHID packet; the input-report queue in production, canned packets under test.
     */
    @FunctionalInterface
    interface PacketSource {
        byte[] next() throws PasskeyException;
    }

    /**
     * Pumps the run loop until an input report is queued, or throws on timeout.
     */
    private static byte[] nextPacket(long deadline) throws PasskeyException {
        while (pendingReports.isEmpty()) {
            if (System.nanoTime() >= deadline) {
                LOG.log(Level.WARNING, "The security key did not respond in time");
                throw new PasskeyTimedOutException("the security key did not respond in time");
            }
            IoKit.CFRunLoopRunInMode(IoKit.kCFRunLoopDefaultMode(), 0.1d, true);
        }
        return pendingReports.removeFirst();
    }

    /**
     * Sends {@code payload} as a CTAPHID message: an init packet plus continuation packets, each a 64-byte report.
     */
    private static void send(Arena arena, MemorySegment device, byte[] channelId, int command, byte[] payload)
            throws PasskeyException {
        LOG.log(Level.TRACE, () -> "CTAPHID send: command=0x" + Integer.toHexString(command)
                + ", payload=" + payload.length + " bytes");
        var report = arena.allocate(HID_REPORT_SIZE);
        for (var packet : fragment(channelId, command, payload)) {
            writeReport(device, report, packet);
        }
    }

    /**
     * Fragments {@code payload} into a CTAPHID init packet (channel, command, big-endian length, first bytes)
     * followed by sequence-numbered continuation packets, each a full 64-byte report.
     */
    static List<byte[]> fragment(byte[] channelId, int command, byte[] payload) {
        var packets = new ArrayList<byte[]>();
        var head = new byte[HID_REPORT_SIZE];
        System.arraycopy(channelId, 0, head, 0, 4);
        head[4] = (byte) command;
        head[5] = (byte) ((payload.length >>> 8) & 0xFF);
        head[6] = (byte) (payload.length & 0xFF);
        var copied = Math.min(payload.length, HID_REPORT_SIZE - 7);
        System.arraycopy(payload, 0, head, 7, copied);
        packets.add(head);
        var sequence = 0;
        while (copied < payload.length) {
            var packet = new byte[HID_REPORT_SIZE];
            System.arraycopy(channelId, 0, packet, 0, 4);
            packet[4] = (byte) (sequence++ & 0x7F);
            var take = Math.min(payload.length - copied, HID_REPORT_SIZE - 5);
            System.arraycopy(payload, copied, packet, 5, take);
            packets.add(packet);
            copied += take;
        }
        return packets;
    }

    /**
     * Copies a 64-byte packet into the native report and sends it as an output report.
     */
    private static void writeReport(MemorySegment device, MemorySegment report, byte[] packet)
            throws PasskeyException {
        MemorySegment.copy(packet, 0, report, JAVA_BYTE, 0L, HID_REPORT_SIZE);
        var status = IoKit.IOHIDDeviceSetReport(device, IoKit.kIOHIDReportTypeOutput(), 0L, report, HID_REPORT_SIZE);
        if (status != IoKit.kIOReturnSuccess()) {
            LOG.log(Level.ERROR, () -> "IOHIDDeviceSetReport failed: 0x" + Integer.toHexString(status));
            throw new PasskeyFailedException("IOHIDDeviceSetReport failed: 0x" + Integer.toHexString(status));
        }
    }

    /**
     * Whether {@code packet}'s 4-byte channel id equals {@code channelId}.
     */
    static boolean sameChannel(byte[] packet, byte[] channelId) {
        return packet[0] == channelId[0] && packet[1] == channelId[1]
                && packet[2] == channelId[2] && packet[3] == channelId[3];
    }

    /**
     * Parses the {@code LocationID} out of an {@code iokit:<hex>} handle.
     */
    static int parseLocationId(String handle) throws PasskeyException {
        try {
            return Integer.parseUnsignedInt(handle.substring(HANDLE_PREFIX.length()), 16);
        } catch (NumberFormatException exception) {
            LOG.log(Level.ERROR, () -> "Invalid security-key handle: " + handle);
            throw new PasskeyFailedException("invalid security-key handle: " + handle);
        }
    }

    /**
     * {@code -[IOHIDReportCallback]}: appends a received input report to the in-flight queue.
     */
    @SuppressWarnings("unused")
    private static void onInputReport(MemorySegment context, int result, MemorySegment sender, int type,
                                      int reportId, MemorySegment report, long reportLength) {
        var queue = pendingReports;
        if (queue == null || report.address() == 0 || reportLength <= 0) {
            return;
        }
        LOG.log(Level.TRACE, () -> "IOKit input-report callback received " + reportLength + " bytes");
        queue.addLast(report.reinterpret(reportLength).toArray(JAVA_BYTE));
    }

    /**
     * Returns the shared input-report upcall stub, building it once.
     */
    private static MemorySegment inputReportStub() {
        var stub = inputReportStub;
        if (stub != null) {
            return stub;
        }
        synchronized (MacosSecurityKeys.class) {
            if (inputReportStub == null) {
                LOG.log(Level.TRACE, "Building the shared IOKit input-report upcall stub");
                try {
                    var handle = MethodHandles.lookup().findStatic(MacosSecurityKeys.class, "onInputReport",
                            MethodType.methodType(void.class, MemorySegment.class, int.class, MemorySegment.class,
                                    int.class, int.class, MemorySegment.class, long.class));
                    var descriptor = FunctionDescriptor.ofVoid(ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT,
                            ADDRESS, JAVA_LONG);
                    inputReportStub = Linker.nativeLinker().upcallStub(handle, descriptor, Arena.global());
                } catch (ReflectiveOperationException exception) {
                    LOG.log(Level.ERROR, "Failed to build the IOKit input-report callback", exception);
                    throw new IllegalStateException("failed to build the IOKit input-report callback", exception);
                }
            }
            return inputReportStub;
        }
    }

    /**
     * Builds a device-matching dictionary for the FIDO usage page (caller owns the reference).
     */
    private static MemorySegment fidoMatchingDictionary(Arena arena) {
        var dictionary = IoKit.CFDictionaryCreateMutable(MemorySegment.NULL, 0,
                IoKit.kCFTypeDictionaryKeyCallBacks(), IoKit.kCFTypeDictionaryValueCallBacks());
        var usagePageKey = cfString(arena, "DeviceUsagePage");
        var usagePageValue = cfNumberInt(arena, FIDO_USAGE_PAGE);
        IoKit.CFDictionarySetValue(dictionary, usagePageKey, usagePageValue);
        IoKit.CFRelease(usagePageKey);
        IoKit.CFRelease(usagePageValue);
        return dictionary;
    }

    /**
     * Creates a {@code CFString} from a Java string (caller owns the reference).
     */
    private static MemorySegment cfString(Arena arena, String value) {
        return IoKit.CFStringCreateWithCString(MemorySegment.NULL, arena.allocateFrom(value, UTF_8),
                IoKit.kCFStringEncodingUTF8());
    }

    /**
     * Reads a {@code CFString} into a Java string, or {@code null} if it is nil or cannot be read.
     */
    private static String cfStringToJava(Arena arena, MemorySegment cfString) {
        if (cfString.address() == 0) {
            return null;
        }
        var buffer = arena.allocate(512);
        var ok = IoKit.CFStringGetCString(cfString, buffer, 512, IoKit.kCFStringEncodingUTF8());
        return ok ? buffer.getString(0, UTF_8) : null;
    }

    /**
     * Creates a {@code CFNumber} holding a 32-bit int (caller owns the reference).
     */
    private static MemorySegment cfNumberInt(Arena arena, int value) {
        var cell = arena.allocate(JAVA_INT);
        cell.set(JAVA_INT, 0, value);
        return IoKit.CFNumberCreate(MemorySegment.NULL, IoKit.kCFNumberSInt32Type(), cell);
    }

    /**
     * Reads a {@code CFNumber} as a 32-bit int, returning {@code defaultValue} when it is nil or unreadable.
     */
    private static int cfNumberToInt(Arena arena, MemorySegment cfNumber, int defaultValue) {
        if (cfNumber.address() == 0) {
            return defaultValue;
        }
        var cell = arena.allocate(JAVA_INT);
        var ok = IoKit.CFNumberGetValue(cfNumber, IoKit.kCFNumberSInt32Type(), cell);
        return ok ? cell.get(JAVA_INT, 0) : defaultValue;
    }
}
