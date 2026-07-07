package com.github.auties00.warden.backend.macos;
import com.github.auties00.warden.hybrid.HybridBleScanner;
import com.github.auties00.warden.hybrid.crypto.HybridCrypto;

import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import com.github.auties00.warden.exception.PasskeyUnavailableException;
import com.github.auties00.warden.backend.macos.bindings.ObjC;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

import static java.lang.foreign.ValueLayout.ADDRESS;

/**
 * Watches for the caBLE Bluetooth advertisement on macOS through CoreBluetooth, driven via the Objective-C
 * runtime bridge ({@link ObjC}), no third-party dependency and no entitlement.
 *
 * <p>CoreBluetooth is delegate-based, so a {@code CBCentralManagerDelegate} class is built at runtime whose two
 * methods are FFM upcall stubs: {@code centralManagerDidUpdateState:} starts scanning once Bluetooth powers on,
 * and {@code centralManager:didDiscoverPeripheral:advertisementData:RSSI:} inspects each advertisement's
 * {@code CBAdvertisementDataServiceDataKey} dictionary for a 20-byte value that {@code matches} accepts. The
 * manager is created with a private dispatch queue, so the callbacks arrive on a libdispatch thread (no main
 * run loop needed) and hand the result to the waiting caller through a latch.
 *
 * @implNote The upcall stubs and the delegate object live in an automatic arena so they remain valid across the
 * dispatch thread; the delegate is detached ({@code setDelegate:nil}) before returning so no callback outlives
 * the scan.
 */
public final class MacosBleScanner implements HybridBleScanner {
    private static final System.Logger LOG = Log.get(MacosBleScanner.class);

    private static final String COREBLUETOOTH =
            "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth";
    // CBManagerState values.
    private static final int CB_MANAGER_STATE_UNSUPPORTED = 2;
    private static final int CB_MANAGER_STATE_UNAUTHORIZED = 3;
    private static final int CB_MANAGER_STATE_POWERED_OFF = 4;
    private static final int CB_MANAGER_STATE_POWERED_ON = 5;
    private static final AtomicInteger DELEGATE_SERIAL = new AtomicInteger();

    @Override
    public byte[] awaitAdvertisement(Predicate<byte[]> matches, Duration timeout)
            throws PasskeyException, InterruptedException {
        LOG.log(Level.INFO, () -> "Starting CoreBluetooth caBLE advertisement scan (timeout=" + timeout + ")");
        // Auto arena: the upcall stubs must be callable from the dispatch thread and outlive this frame's locals.
        var arena = Arena.ofAuto();
        LOG.log(Level.TRACE, () -> "dlopen(" + COREBLUETOOTH + ")");
        ObjC.dlopen(arena, COREBLUETOOTH);

        var session = new Session(matches);
        var delegateClass = buildDelegateClass(arena, session);
        var delegate = ObjC.msgSend(ObjC.msgSend(delegateClass, ObjC.sel("alloc")), ObjC.sel("init"));
        var queue = dispatchQueueCreate(arena, "com.github.auties00.warden.cable");

        LOG.log(Level.TRACE, "msgSend: alloc/initWithDelegate:queue: on CBCentralManager");
        var managerClass = ObjC.objc_getClass("CBCentralManager");
        var manager = ObjC.msgSend(ObjC.msgSend(managerClass, ObjC.sel("alloc")),
                ObjC.sel("initWithDelegate:queue:"), delegate, queue);
        try {
            if (!session.latch.await(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                LOG.log(Level.WARNING, "No nearby device advertised over Bluetooth before the timeout elapsed");
                throw new PasskeyTimedOutException("no nearby device advertised over Bluetooth in time");
            }
            var failure = session.failure.get();
            if (failure != null) {
                throw failure;
            }
            LOG.log(Level.DEBUG, () -> "caBLE scan complete; returning matched advertisement ("
                    + (session.found.get() != null ? session.found.get().length : 0) + " bytes)");
            return session.found.get();
        } finally {
            LOG.log(Level.DEBUG, "Stopping CoreBluetooth scan and detaching delegate");
            ObjC.msgSendVoid(manager, ObjC.sel("stopScan"));
            ObjC.msgSendVoid(manager, ObjC.sel("setDelegate:"), MemorySegment.NULL);
        }
    }

    /**
     * Builds and registers a fresh {@code CBCentralManagerDelegate} class whose two methods are upcall stubs
     * bound to {@code session}.
     */
    private static MemorySegment buildDelegateClass(Arena arena, Session session) {
        var linker = Linker.nativeLinker();
        var lookup = MethodHandles.lookup();
        try {
            var nsObject = ObjC.objc_getClass("NSObject");
            var name = "WardenCableDelegate" + DELEGATE_SERIAL.incrementAndGet();
            LOG.log(Level.TRACE, () -> "Synthesising CoreBluetooth delegate class " + name);
            var delegateClass = ObjC.allocateClassPair(nsObject, name);
            if (delegateClass.address() == 0) {
                LOG.log(Level.ERROR, "Could not create the CoreBluetooth delegate class");
                throw new PasskeyFailedException("could not create the CoreBluetooth delegate class");
            }

            var updateState = lookup.bind(session, "onUpdateState",
                    MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class, MemorySegment.class));
            var updateStateStub = linker.upcallStub(updateState,
                    FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, ADDRESS), arena);
            ObjC.addMethod(delegateClass, ObjC.sel("centralManagerDidUpdateState:"), updateStateStub, "v@:@");

            var discover = lookup.bind(session, "onDiscover",
                    MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class, MemorySegment.class,
                            MemorySegment.class, MemorySegment.class, MemorySegment.class));
            var discoverStub = linker.upcallStub(discover,
                    FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS), arena);
            ObjC.addMethod(delegateClass, ObjC.sel("centralManager:didDiscoverPeripheral:advertisementData:RSSI:"),
                    discoverStub, "v@:@@@@");

            ObjC.registerClassPair(delegateClass);
            LOG.log(Level.DEBUG, () -> "Registered CoreBluetooth delegate class " + name);
            return delegateClass;
        } catch (PasskeyException exception) {
            LOG.log(Level.ERROR, "Failed to build the CoreBluetooth delegate class", exception);
            throw new IllegalStateException(exception);
        } catch (ReflectiveOperationException exception) {
            LOG.log(Level.ERROR, "Could not bind the CoreBluetooth delegate upcalls", exception);
            throw new IllegalStateException("could not bind the CoreBluetooth delegate upcalls", exception);
        }
    }

    private static MemorySegment dispatchQueueCreate(Arena arena, String label) {
        LOG.log(Level.TRACE, () -> "dispatch_queue_create(label=" + label + ")");
        var linker = Linker.nativeLinker();
        var handle = linker.downcallHandle(linker.defaultLookup().findOrThrow("dispatch_queue_create"),
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        try {
            return (MemorySegment) handle.invokeExact(arena.allocateFrom(label), MemorySegment.NULL);
        } catch (Throwable throwable) {
            LOG.log(Level.ERROR, "Could not create a dispatch queue", throwable);
            throw new IllegalStateException("could not create a dispatch queue", throwable);
        }
    }

    /**
     * Extracts a 20-byte caBLE advert from a {@code CBAdvertisementData} dictionary, or {@code null}.
     */
    private static byte[] extractAdvert(MemorySegment advertisementData, Predicate<byte[]> matches) {
        if (advertisementData.address() == 0) {
            return null;
        }
        try (var arena = Arena.ofConfined()) {
            var serviceData = ObjC.msgSend(advertisementData, ObjC.sel("objectForKey:"),
                    ObjC.nsString(arena, "kCBAdvDataServiceData"));
            if (serviceData.address() == 0) {
                return null;
            }
            var enumerator = ObjC.msgSend(serviceData, ObjC.sel("objectEnumerator"));
            for (var value = ObjC.msgSend(enumerator, ObjC.sel("nextObject"));
                 value.address() != 0;
                 value = ObjC.msgSend(enumerator, ObjC.sel("nextObject"))) {
                var bytes = ObjC.dataToBytes(value);
                if (bytes != null) {
                    LOG.log(Level.TRACE, () -> "Discovered advertisement service-data (" + bytes.length + " bytes): "
                            + HexFormat.of().formatHex(bytes));
                }
                if (bytes != null && bytes.length == HybridCrypto.ADVERT_SIZE && matches.test(bytes)) {
                    LOG.log(Level.DEBUG, () -> "caBLE advertisement matched (" + bytes.length + " bytes)");
                    return bytes;
                }
            }
            return null;
        }
    }

    /**
     * The per-scan state the delegate upcalls are bound to.
     */
    private static final class Session {
        private final Predicate<byte[]> matches;
        private final AtomicReference<byte[]> found = new AtomicReference<>();
        private final AtomicReference<PasskeyException> failure = new AtomicReference<>();
        private final CountDownLatch latch = new CountDownLatch(1);

        private Session(Predicate<byte[]> matches) {
            this.matches = matches;
        }

        /**
         * {@code centralManagerDidUpdateState:}, start scanning once Bluetooth is powered on, or fail fast if
         * it is off/unavailable rather than waiting out the whole timeout.
         */
        void onUpdateState(MemorySegment self, MemorySegment cmd, MemorySegment central) {
            try {
                var state = (int) ObjC.msgSendLong(central, ObjC.sel("state"));
                LOG.log(Level.DEBUG, () -> "CBManagerState changed to " + state);
                if (state == CB_MANAGER_STATE_POWERED_ON) {
                    LOG.log(Level.DEBUG, "Bluetooth powered on; starting scan for peripherals");
                    ObjC.msgSendVoid(central, ObjC.sel("scanForPeripheralsWithServices:options:"),
                            MemorySegment.NULL, MemorySegment.NULL);
                } else if (state == CB_MANAGER_STATE_UNSUPPORTED || state == CB_MANAGER_STATE_UNAUTHORIZED
                        || state == CB_MANAGER_STATE_POWERED_OFF) {
                    LOG.log(Level.WARNING, () -> "Bluetooth unavailable: " + unavailable(state));
                    failure.compareAndSet(null, new PasskeyUnavailableException(unavailable(state)));
                    latch.countDown();
                }
                // Unknown/Resetting are transient; keep waiting for a later state change.
            } catch (Throwable ignored) {
                LOG.log(Level.TRACE, "Ignored error in centralManagerDidUpdateState:", ignored);
                // never let an exception cross back into Objective-C
            }
        }

        private static String unavailable(int state) {
            return switch (state) {
                case CB_MANAGER_STATE_UNSUPPORTED -> "this Mac has no Bluetooth Low Energy support";
                case CB_MANAGER_STATE_UNAUTHORIZED ->
                        "Bluetooth access is not authorized (grant the application Bluetooth permission)";
                case CB_MANAGER_STATE_POWERED_OFF -> "Bluetooth is powered off";
                default -> "Bluetooth is unavailable (CBManagerState " + state + ")";
            };
        }

        /**
         * {@code centralManager:didDiscoverPeripheral:advertisementData:RSSI:}, match the advert.
         */
        void onDiscover(MemorySegment self, MemorySegment cmd, MemorySegment central, MemorySegment peripheral,
                        MemorySegment advertisementData, MemorySegment rssi) {
            try {
                if (found.get() != null) {
                    return;
                }
                LOG.log(Level.TRACE, "centralManager:didDiscoverPeripheral: inspecting advertisement");
                var advert = extractAdvert(advertisementData, matches);
                if (advert != null && found.compareAndSet(null, advert)) {
                    LOG.log(Level.DEBUG, "Matched caBLE advertisement; signalling the waiting scan");
                    latch.countDown();
                }
            } catch (Throwable ignored) {
                LOG.log(Level.TRACE, "Ignored error in centralManager:didDiscoverPeripheral:", ignored);
                // never let an exception cross back into Objective-C
            }
        }
    }
}
