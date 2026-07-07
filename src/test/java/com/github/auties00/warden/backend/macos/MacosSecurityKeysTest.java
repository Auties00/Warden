package com.github.auties00.warden.backend.macos;

import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNoCredentialException;
import com.github.auties00.warden.exception.PasskeyTimedOutException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises {@link MacosSecurityKeys}. The CTAPHID protocol logic, report fragmentation and reassembly,
 * the {@code iokit:} handle parse, and the channel check, is pure and runs on every OS. The
 * {@code @EnabledOnOs(MAC)} tests drive the real IOKit HID path: enumeration, and the fail-fast when the chosen
 * key is not connected. Running an actual assertion needs a plugged-in key and a user touch, so it is left out.
 */
class MacosSecurityKeysTest {
    private static final byte[] CHANNEL = {0x11, 0x22, 0x33, 0x44};
    private static final byte[] OTHER_CHANNEL = {(byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD};
    // CTAPHID commands, already OR-ed with the 0x80 init-packet bit (mirroring MacosSecurityKeys).
    private static final int CTAPHID_CBOR = 0x90;
    private static final int CTAPHID_KEEPALIVE = 0xBB;
    private static final int CTAPHID_ERROR = 0xBF;
    private static final int REPORT_SIZE = 64;

    @Test
    @DisplayName("a short payload becomes a single 64-byte init report")
    void fragmentSinglePacket() {
        var payload = pattern(10);
        var packets = MacosSecurityKeys.fragment(CHANNEL, CTAPHID_CBOR, payload);
        assertEquals(1, packets.size());
        var head = packets.getFirst();
        assertEquals(REPORT_SIZE, head.length);
        assertArrayEquals(CHANNEL, Arrays.copyOfRange(head, 0, 4));
        assertEquals((byte) CTAPHID_CBOR, head[4]);
        assertEquals(0, head[5]);   // length high byte
        assertEquals(10, head[6]);  // length low byte
        assertArrayEquals(payload, Arrays.copyOfRange(head, 7, 7 + payload.length));
    }

    @Test
    @DisplayName("a payload past the init packet spills into sequence-numbered continuation reports")
    void fragmentMultiplePackets() {
        // The init report carries 57 payload bytes (64 - 7 header); each continuation carries 59 (64 - 5).
        var payload = pattern(57 + 59 + 20);
        var packets = MacosSecurityKeys.fragment(CHANNEL, CTAPHID_CBOR, payload);
        assertEquals(3, packets.size());
        assertEquals((byte) CTAPHID_CBOR, packets.get(0)[4]);
        assertEquals(0, packets.get(1)[4]); // first continuation, sequence 0
        assertEquals(1, packets.get(2)[4]); // second continuation, sequence 1
        for (var packet : packets) {
            assertEquals(REPORT_SIZE, packet.length);
            assertArrayEquals(CHANNEL, Arrays.copyOfRange(packet, 0, 4));
        }
    }

    @Test
    @DisplayName("fragment then reassemble round-trips payloads across the packet boundaries")
    void reassembleRoundTrips() throws PasskeyException {
        for (var size : new int[]{0, 1, 56, 57, 58, 100, 130, 500}) {
            var payload = pattern(size);
            var packets = MacosSecurityKeys.fragment(CHANNEL, CTAPHID_CBOR, payload);
            assertArrayEquals(payload, MacosSecurityKeys.reassemble(CHANNEL, source(packets)),
                    "round-trip failed for " + size + " bytes");
        }
    }

    @Test
    @DisplayName("reassemble skips reports for other channels")
    void reassembleSkipsOtherChannels() throws PasskeyException {
        var payload = pattern(80);
        var packets = new ArrayList<byte[]>();
        packets.addAll(MacosSecurityKeys.fragment(OTHER_CHANNEL, CTAPHID_CBOR, pattern(5)));
        packets.addAll(MacosSecurityKeys.fragment(CHANNEL, CTAPHID_CBOR, payload));
        assertArrayEquals(payload, MacosSecurityKeys.reassemble(CHANNEL, source(packets)));
    }

    @Test
    @DisplayName("reassemble waits through a keepalive frame and returns the following message")
    void reassembleSkipsKeepalive() throws PasskeyException {
        var payload = pattern(40);
        var packets = new ArrayList<byte[]>();
        packets.addAll(MacosSecurityKeys.fragment(CHANNEL, CTAPHID_KEEPALIVE, new byte[]{0x01}));
        packets.addAll(MacosSecurityKeys.fragment(CHANNEL, CTAPHID_CBOR, payload));
        assertArrayEquals(payload, MacosSecurityKeys.reassemble(CHANNEL, source(packets)));
    }

    @Test
    @DisplayName("reassemble raises on a CTAPHID error frame")
    void reassembleThrowsOnError() {
        var packets = MacosSecurityKeys.fragment(CHANNEL, CTAPHID_ERROR, new byte[]{0x2b});
        assertThrows(PasskeyFailedException.class, () -> MacosSecurityKeys.reassemble(CHANNEL, source(packets)));
    }

    @Test
    @DisplayName("a well-formed iokit: handle yields its unsigned LocationID")
    void parseLocationIdValid() throws PasskeyException {
        assertEquals(0x1a2b, MacosSecurityKeys.parseLocationId(MacosSecurityKeys.HANDLE_PREFIX + "1a2b"));
        assertEquals(0x10, MacosSecurityKeys.parseLocationId("iokit:10"));
        // A LocationID with the high bit set must be read as unsigned rather than overflowing.
        assertEquals(0xfd020000, MacosSecurityKeys.parseLocationId("iokit:fd020000"));
    }

    @Test
    @DisplayName("a malformed handle is rejected")
    void parseLocationIdInvalid() {
        assertThrows(PasskeyFailedException.class, () -> MacosSecurityKeys.parseLocationId("iokit:not-hex"));
    }

    @Test
    @DisplayName("sameChannel compares only the leading four bytes")
    void sameChannelComparesChannelId() {
        var packet = MacosSecurityKeys.fragment(CHANNEL, CTAPHID_CBOR, pattern(4)).getFirst();
        assertTrue(MacosSecurityKeys.sameChannel(packet, CHANNEL));
        assertFalse(MacosSecurityKeys.sameChannel(packet, OTHER_CHANNEL));
    }

    @Test
    @DisplayName("enumerate lists the connected security keys (empty when none) and never returns null")
    @EnabledOnOs(OS.MAC)
    void enumerateReturnsHandles() {
        var keys = MacosSecurityKeys.enumerate();
        assertNotNull(keys);
        for (var key : keys) {
            assertTrue(key.handle().startsWith(MacosSecurityKeys.HANDLE_PREFIX));
        }
    }

    @Test
    @DisplayName("asserting against a LocationID no connected key uses fails fast, before any user gesture")
    @EnabledOnOs(OS.MAC)
    void assertAgainstMissingKeyThrows() throws PasskeyException {
        // Pick a LocationID no connected key is using, so findDevice misses and the ceremony never starts.
        var used = new HashSet<Integer>();
        for (var key : MacosSecurityKeys.enumerate()) {
            used.add(MacosSecurityKeys.parseLocationId(key.handle()));
        }
        var unused = 0;
        while (used.contains(unused)) {
            unused++;
        }
        var handle = MacosSecurityKeys.HANDLE_PREFIX + Integer.toHexString(unused);
        var request = new PasskeyRequest("example.com", new byte[]{1, 2, 3, 4}, "https://example.com");
        assertThrows(PasskeyNoCredentialException.class,
                () -> MacosSecurityKeys.assertAgainst(handle, request, "{}".getBytes(UTF_8)));
    }

    /**
     * Hands out the given packets in order, then throws as the native queue would on timeout.
     */
    private static MacosSecurityKeys.PacketSource source(List<byte[]> packets) {
        var queue = new ArrayDeque<>(packets);
        return () -> {
            var next = queue.pollFirst();
            if (next == null) {
                throw new PasskeyTimedOutException("test packet source exhausted");
            }
            return next;
        };
    }

    private static byte[] pattern(int size) {
        var bytes = new byte[size];
        for (var i = 0; i < size; i++) {
            bytes[i] = (byte) (i * 7 + 3);
        }
        return bytes;
    }
}
