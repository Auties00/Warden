/*
I still haven't finished working on Daedalus,
so I hand rolled this quick JSON implementation.
TODO: Switch to daedalus when done if I remember
 */
package com.github.auties00.warden.util;

/**
 * The write surface shared by {@link JsonWriter} (which encodes to bytes) and {@link JsonSizer} (which only
 * measures the encoded length). A model describes its JSON once against a {@code JsonSink}, and the caller decides
 * whether that description is turned into bytes or just counted, so sizing and encoding stay in step.
 */
public interface JsonSink {
    /**
     * Begins a JSON object; pair with {@link #endObject()}.
     */
    JsonSink beginObject();

    /**
     * Begins an object as the value of member {@code name}; convenience for {@code name(name).beginObject()}.
     */
    JsonSink beginObject(String name);

    /**
     * Ends the current JSON object.
     */
    JsonSink endObject();

    /**
     * Begins a JSON array; pair with {@link #endArray()}.
     */
    JsonSink beginArray();

    /**
     * Begins an array as the value of member {@code name}; convenience for {@code name(name).beginArray()}.
     */
    JsonSink beginArray(String name);

    /**
     * Ends the current JSON array.
     */
    JsonSink endArray();

    /**
     * Writes a member name inside the current object; follow it with a value.
     */
    JsonSink name(String name);

    /**
     * Writes a string value, or {@code null} for the JSON literal {@code null}.
     */
    JsonSink value(String value);

    /**
     * Writes a boolean value.
     */
    JsonSink value(boolean value);

    /**
     * Writes an integer value.
     */
    JsonSink value(long value);

    /**
     * Writes a finite floating-point value.
     */
    JsonSink value(double value);

    /**
     * Writes the JSON literal {@code null}.
     */
    JsonSink nullValue();

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    JsonSink field(String name, String value);

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    JsonSink field(String name, boolean value);

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    JsonSink field(String name, long value);

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    JsonSink field(String name, double value);

    /**
     * The number of UTF-8 bytes written or measured so far.
     */
    int size();
}
