/*
I still haven't finished working on Daedalus,
so I hand rolled this quick CBOR implementation.
TODO: Switch to daedalus when done if we ever support it in Daedalus(og idea was to support JSON and Protobuf) and if I remember to migrate here.
 */
package com.github.auties00.warden.util;

/**
 * Computes the exact encoded length of a CBOR document without producing any bytes, mirroring {@link CborWriter}
 * item for item. A model sizes a buffer through this (via {@link CborSink}) before encoding into it, so framing
 * needs no throwaway encode. Assumes well-formed UTF-16 text (no unpaired surrogates), which every protocol
 * string is.
 */
public final class CborSizer implements CborSink {
    private int size;

    @Override
    public CborSizer writeMapHeader(int entries) {
        size += headerSize(entries);
        return this;
    }

    @Override
    public CborSizer writeArrayHeader(int elements) {
        size += headerSize(elements);
        return this;
    }

    @Override
    public CborSizer writeUnsigned(long value) {
        size += headerSize(value);
        return this;
    }

    @Override
    public CborSizer writeText(String value) {
        var length = utf8Length(value);
        size += headerSize(length) + length;
        return this;
    }

    @Override
    public CborSizer writeBytes(byte[] value) {
        size += headerSize(value.length) + value.length;
        return this;
    }

    @Override
    public CborSizer writeBool(boolean value) {
        size += 1;
        return this;
    }

    @Override
    public int size() {
        return size;
    }

    /**
     * The number of bytes a CBOR type-and-length header takes for {@code length}.
     */
    private static int headerSize(long length) {
        if (length < 24) {
            return 1;
        }
        if (length < 0x100) {
            return 2;
        }
        if (length < 0x10000) {
            return 3;
        }
        if (length < 0x100000000L) {
            return 5;
        }
        return 9;
    }

    /**
     * The UTF-8 byte length of {@code value}, matching {@code String.getBytes(UTF_8)} for well-formed UTF-16.
     */
    private static int utf8Length(String value) {
        var length = 0;
        for (var i = 0; i < value.length(); i++) {
            var c = value.charAt(i);
            if (c < 0x80) {
                length += 1;
            } else if (c < 0x800) {
                length += 2;
            } else if (Character.isHighSurrogate(c) && i + 1 < value.length()
                    && Character.isLowSurrogate(value.charAt(i + 1))) {
                length += 4;
                i++;
            } else {
                length += 3;
            }
        }
        return length;
    }
}
