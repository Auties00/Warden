/*
I still haven't finished working on Daedalus,
so I hand rolled this quick CBOR implementation.
TODO: Switch to daedalus when done if we ever support it in Daedalus(og idea was to support JSON and Protobuf) and if I remember to migrate here.
 */
package com.github.auties00.warden.util;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * A fast, dependency-free streaming reader for CBOR.
 *
 * <p>Instances are not thread-safe; each builds a single document.
 */
public final class CborReader {
    // Read big-endian CBOR arguments in a single load rather than a shift chain.
    private static final VarHandle SHORT_BE = MethodHandles.byteArrayViewVarHandle(short[].class, ByteOrder.BIG_ENDIAN);
    private static final VarHandle INT_BE = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.BIG_ENDIAN);
    private static final VarHandle LONG_BE = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.BIG_ENDIAN);

    private static final int MAJOR_UNSIGNED = 0;
    private static final int MAJOR_NEGATIVE = 1;
    private static final int MAJOR_BYTE_STRING = 2;
    private static final int MAJOR_TEXT_STRING = 3;
    private static final int MAJOR_ARRAY = 4;
    private static final int MAJOR_MAP = 5;
    private static final int MAJOR_SIMPLE = 7;

    // CBOR argument (additional-info) encodings and the boolean simple values.
    private static final int ARG_UINT8 = 24;
    private static final int ARG_UINT16 = 25;
    private static final int ARG_UINT32 = 26;
    private static final int ARG_UINT64 = 27;
    private static final int SIMPLE_FALSE = 0xF4;
    private static final int SIMPLE_TRUE = 0xF5;

    private final byte[] data;
    private int position;

    public CborReader(byte[] data) {
        this(data, 0);
    }

    public CborReader(byte[] data, int offset) {
        this.data = data;
        this.position = offset;
    }

    /**
     * Reads a definite-length map header and returns the number of key/value pairs that follow.
     */
    public int readMapHeader() {
        return (int) readArgument(MAJOR_MAP, "map");
    }

    /**
     * Reads a definite-length array header and returns the number of elements that follow.
     */
    public int readArrayHeader() {
        return (int) readArgument(MAJOR_ARRAY, "array");
    }

    /**
     * Reads an unsigned integer.
     */
    public long readUnsigned() {
        return readArgument(MAJOR_UNSIGNED, "unsigned integer");
    }

    /**
     * Reads a UTF-8 text string.
     */
    public String readTextString() {
        var length = (int) readArgument(MAJOR_TEXT_STRING, "text string");
        var text = new String(data, position, length, UTF_8);
        position += length;
        return text;
    }

    /**
     * Reads a byte string.
     */
    public byte[] readByteString() {
        var length = (int) readArgument(MAJOR_BYTE_STRING, "byte string");
        var bytes = Arrays.copyOfRange(data, position, position + length);
        position += length;
        return bytes;
    }

    /**
     * Reads a boolean.
     */
    public boolean readBoolean() {
        var initial = data[position++] & 0xFF;
        return switch (initial) {
            case SIMPLE_TRUE -> true;
            case SIMPLE_FALSE -> false;
            default -> throw new IllegalArgumentException(
                    "expected a CBOR boolean but found 0x" + Integer.toHexString(initial));
        };
    }

    /**
     * Skips the next data item entirely, recursing through arrays and maps. Lets a record ignore keys it does
     * not model.
     */
    public void skipValue() {
        var initial = data[position++] & 0xFF;
        var majorType = initial >> 5;
        var minor = initial & 0x1F;
        switch (majorType) {
            case MAJOR_UNSIGNED, MAJOR_NEGATIVE, MAJOR_SIMPLE -> argument(minor);
            case MAJOR_BYTE_STRING, MAJOR_TEXT_STRING -> position += (int) argument(minor);
            case MAJOR_ARRAY -> {
                var count = argument(minor);
                for (var i = 0L; i < count; i++) {
                    skipValue();
                }
            }
            case MAJOR_MAP -> {
                var count = argument(minor);
                for (var i = 0L; i < count; i++) {
                    skipValue();
                    skipValue();
                }
            }
            default -> throw new IllegalArgumentException("cannot skip CBOR major type " + majorType);
        }
    }

    private long readArgument(int expectedMajorType, String description) {
        var initial = data[position++] & 0xFF;
        var majorType = initial >> 5;
        if (majorType != expectedMajorType) {
            throw new IllegalArgumentException("expected a CBOR " + description + " but found major type " + majorType);
        }
        return argument(initial & 0x1F);
    }

    private long argument(int minor) {
        if (minor < ARG_UINT8) {
            return minor;
        }
        return switch (minor) {
            case ARG_UINT8 -> data[position++] & 0xFF;
            case ARG_UINT16 -> {
                var value = ((short) SHORT_BE.get(data, position)) & 0xFFFF;
                position += 2;
                yield (long) value;
            }
            case ARG_UINT32 -> {
                var value = ((int) INT_BE.get(data, position)) & 0xFFFFFFFFL;
                position += 4;
                yield value;
            }
            case ARG_UINT64 -> {
                var value = (long) LONG_BE.get(data, position);
                position += 8;
                yield value;
            }
            default -> throw new IllegalArgumentException("unsupported CBOR argument encoding " + minor);
        };
    }
}
