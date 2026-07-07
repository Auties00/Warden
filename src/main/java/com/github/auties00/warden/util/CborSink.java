/*
I still haven't finished working on Daedalus,
so I hand rolled this quick CBOR implementation.
TODO: Switch to daedalus when done if we ever support it in Daedalus(og idea was to support JSON and Protobuf) and if I remember to migrate here.
 */
package com.github.auties00.warden.util;

/**
 * The write surface shared by {@link CborWriter} (which encodes to bytes) and {@link CborSizer} (which only
 * measures the encoded length). A model describes its CBOR once against a {@code CborSink}, and the caller
 * decides whether that description is turned into bytes or just counted, so sizing and encoding can never
 * drift apart.
 */
public interface CborSink {
    /**
     * Writes a definite-length map header for {@code entries} key/value pairs.
     */
    CborSink writeMapHeader(int entries);

    /**
     * Writes a definite-length array header for {@code elements} items.
     */
    CborSink writeArrayHeader(int elements);

    /**
     * Writes an unsigned integer.
     */
    CborSink writeUnsigned(long value);

    /**
     * Writes a UTF-8 text string.
     */
    CborSink writeText(String value);

    /**
     * Writes a byte string.
     */
    CborSink writeBytes(byte[] value);

    /**
     * Writes a boolean.
     */
    CborSink writeBool(boolean value);

    /**
     * The number of CBOR bytes written or measured so far.
     */
    int size();
}
