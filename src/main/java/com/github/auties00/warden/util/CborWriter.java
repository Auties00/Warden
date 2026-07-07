/*
I still haven't finished working on Daedalus,
so I hand rolled this quick CBOR implementation.
TODO: Switch to daedalus when done if we ever support it in Daedalus(og idea was to support JSON and Protobuf) and if I remember to migrate here.
 */
package com.github.auties00.warden.util;

import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * A fast, dependency-free streaming writer for CBOR.
 *
 * <p>Writes into a fixed {@code byte[]} sized at construction, throwing if the document would overflow it, so a
 * caller sizes the buffer exactly with {@link CborSizer} first (no reallocation, no slack). Besides
 * {@link #toByteArray()}, it can copy its bytes into a caller-owned buffer at an offset
 * ({@link #toByteArray(byte[], int)}) to frame the output behind a prefix.
 *
 * <p>Instances are not thread-safe; each builds a single document.
 */
public final class CborWriter implements CborSink {
    private static final int MAJOR_UNSIGNED = 0;
    private static final int MAJOR_BYTE_STRING = 2;
    private static final int MAJOR_TEXT_STRING = 3;
    private static final int MAJOR_ARRAY = 4;
    private static final int MAJOR_MAP = 5;
    // CBOR argument (additional-info) encodings and the boolean simple values.
    private static final int ARG_UINT8 = 24;
    private static final int ARG_UINT16 = 25;
    private static final int ARG_UINT32 = 26;
    private static final int ARG_UINT64 = 27;
    private static final int SIMPLE_FALSE = 0xF4;
    private static final int SIMPLE_TRUE = 0xF5;

    private final byte[] buffer;
    private int size;

    public CborWriter(int capacity) {
        this.buffer = new byte[capacity];
    }

    public CborWriter writeMapHeader(int entries) {
        return writeTypeAndLength(MAJOR_MAP, entries);
    }

    public CborWriter writeArrayHeader(int elements) {
        return writeTypeAndLength(MAJOR_ARRAY, elements);
    }

    public CborWriter writeUnsigned(long value) {
        return writeTypeAndLength(MAJOR_UNSIGNED, value);
    }

    public CborWriter writeText(String value) {
        var bytes = value.getBytes(UTF_8);
        writeTypeAndLength(MAJOR_TEXT_STRING, bytes.length);
        append(bytes);
        return this;
    }

    public CborWriter writeBytes(byte[] value) {
        writeTypeAndLength(MAJOR_BYTE_STRING, value.length);
        append(value);
        return this;
    }

    public CborWriter writeBool(boolean value) {
        appendByte(value ? SIMPLE_TRUE : SIMPLE_FALSE);
        return this;
    }

    /**
     * The number of bytes written so far.
     */
    public int size() {
        return size;
    }

    /**
     * Returns a copy of the bytes written.
     */
    public byte[] toByteArray() {
        return Arrays.copyOf(buffer, size);
    }

    /**
     * Copies the bytes written into {@code destination} starting at {@code offset}, and returns the next free
     * index ({@code offset + }{@link #size()}). The destination must have room.
     */
    public int toByteArray(byte[] destination, int offset) {
        System.arraycopy(buffer, 0, destination, offset, size);
        return offset + size;
    }

    private CborWriter writeTypeAndLength(int majorType, long length) {
        var major = majorType << 5;
        if (length < ARG_UINT8) {
            appendByte(major | (int) length);
        } else if (length < 0x100) {
            appendByte(major | ARG_UINT8);
            appendByte((int) length);
        } else if (length < 0x10000) {
            appendByte(major | ARG_UINT16);
            appendByte((int) (length >>> 8));
            appendByte((int) length);
        } else if (length < 0x100000000L) {
            appendByte(major | ARG_UINT32);
            appendByte((int) (length >>> 24));
            appendByte((int) (length >>> 16));
            appendByte((int) (length >>> 8));
            appendByte((int) length);
        } else {
            appendByte(major | ARG_UINT64);
            for (var shift = 56; shift >= 0; shift -= 8) {
                appendByte((int) (length >>> shift));
            }
        }
        return this;
    }

    private void appendByte(int b) {
        ensureCapacity(1);
        buffer[size++] = (byte) b;
    }

    private void append(byte[] bytes) {
        ensureCapacity(bytes.length);
        System.arraycopy(bytes, 0, buffer, size, bytes.length);
        size += bytes.length;
    }

    private void ensureCapacity(int extra) {
        if (size + extra > buffer.length) {
            throw new IllegalStateException("CborWriter capacity " + buffer.length + " exceeded");
        }
    }
}
