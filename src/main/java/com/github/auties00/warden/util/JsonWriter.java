/*
I still haven't finished working on Daedalus,
so I hand rolled this quick JSON implementation.
This lib doesn't even need a JsonReader btw.
TODO: Switch to daedalus when done if I remember
 */
package com.github.auties00.warden.util;

import java.nio.charset.Charset;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * A fast, dependency-free streaming writer for JSON (RFC 8259).
 *
 * <p>Writes into a fixed {@code byte[]} sized at construction, throwing if the document would overflow it, so a
 * caller sizes the buffer exactly with {@link JsonSizer} first (no reallocation, no slack).
 *
 * <p>The hot paths were tuned against JMH measurements on JDK 25: ASCII string content is bulk-copied with the
 * JDK's Latin-1 {@code String → byte[]} memcpy after a single scan for characters needing work, longs are encoded
 * backwards two digits at a time from a precomputed length, and structural state lives in two bitmask stacks
 * instead of an array, so building a document allocates nothing beyond the buffer.
 *
 * <p>Nesting deeper than 63 levels is rejected, which keeps the scope stacks in two longs; the documents Warden
 * builds are at most a handful of levels deep.
 *
 * <p>Instances are not thread-safe; each builds a single document.
 */
public final class JsonWriter implements JsonSink {
    /**
     * Escape rule for each of the 128 ASCII code points: {@code 0} means emit the byte as-is; a positive value
     * is the letter emitted after a backslash (quote, backslash, backspace, form-feed, newline, return, tab);
     * {@code -1} means emit the generic six-character Unicode escape (the remaining C0 control characters).
     */
    private static final byte[] ESCAPE = new byte[128];
    private static final byte[] HEX = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    /**
     * The two decimal digits of each value in [0, 100), so the long encoder emits digits in pairs and halves
     * the divisions (the same technique as the JDK's {@code DecimalDigits}).
     */
    private static final byte[] PAIRS = new byte[200];
    private static final long[] POW10 = new long[19];
    private static final byte[] MIN_LONG = {'-', '9', '2', '2', '3', '3', '7', '2', '0', '3', '6', '8', '5', '4', '7', '7', '5', '8', '0', '8'};
    /**
     * Strings at least this long take the scan-then-bulk-copy path; shorter ones are cheaper to copy byte by
     * byte than to scan twice. The crossover was measured, not assumed.
     */
    private static final int BULK_COPY_THRESHOLD = 16;

    static {
        for (var c = 0; c < 0x20; c++) {
            ESCAPE[c] = -1;
        }
        ESCAPE['"'] = '"';
        ESCAPE['\\'] = '\\';
        ESCAPE['\b'] = 'b';
        ESCAPE['\f'] = 'f';
        ESCAPE['\n'] = 'n';
        ESCAPE['\r'] = 'r';
        ESCAPE['\t'] = 't';
        for (var i = 0; i < 100; i++) {
            PAIRS[i << 1] = (byte) ('0' + i / 10);
            PAIRS[(i << 1) + 1] = (byte) ('0' + i % 10);
        }
        var power = 1L;
        for (var i = 0; i < 19; i++) {
            POW10[i] = power;
            power *= 10;
        }
    }

    private final byte[] buffer;
    private int size;
    /**
     * Structural state, one bit per nesting level (bit 0 is the document itself): {@code objectMask} marks the
     * levels that are objects rather than arrays, {@code nonemptyMask} the levels that already hold a value
     * (for the document, that the single root was written). Together with {@code afterName} — a member name was
     * written and its value is pending — they encode the same scope machine an explicit stack would, without
     * allocating one.
     */
    private long objectMask;
    private long nonemptyMask;
    private int depth;
    private boolean afterName;

    public JsonWriter(int capacity) {
        this.buffer = new byte[capacity];
    }

    /**
     * Begins a JSON object; pair with {@link #endObject()}.
     */
    public JsonWriter beginObject() {
        return open(true, (byte) '{');
    }

    /**
     * Begins an object as the value of member {@code name}; convenience for {@code name(name).beginObject()}.
     */
    public JsonWriter beginObject(String name) {
        return name(name).beginObject();
    }

    /**
     * Ends the current JSON object.
     */
    public JsonWriter endObject() {
        if (depth == 0 || (objectMask >>> depth & 1) == 0 || afterName) {
            throw new IllegalStateException("unbalanced '}'");
        }
        depth--;
        append((byte) '}');
        return this;
    }

    /**
     * Begins a JSON array; pair with {@link #endArray()}.
     */
    public JsonWriter beginArray() {
        return open(false, (byte) '[');
    }

    /**
     * Begins an array as the value of member {@code name}; convenience for {@code name(name).beginArray()}.
     */
    public JsonWriter beginArray(String name) {
        return name(name).beginArray();
    }

    /**
     * Ends the current JSON array.
     */
    public JsonWriter endArray() {
        if (depth == 0 || (objectMask >>> depth & 1) != 0) {
            throw new IllegalStateException("unbalanced ']'");
        }
        depth--;
        append((byte) ']');
        return this;
    }

    /**
     * Writes a member name inside the current object; follow it with a value.
     *
     * @throws IllegalStateException if the writer is not directly inside an object expecting a name
     */
    public JsonWriter name(String name) {
        if (name == null) {
            throw new NullPointerException("name == null");
        }
        if (depth == 0 || (objectMask >>> depth & 1) == 0 || afterName) {
            throw new IllegalStateException("a name is only valid inside an object");
        }
        if ((nonemptyMask >>> depth & 1) != 0) {
            append((byte) ',');
        }
        writeString(name);
        append((byte) ':');
        afterName = true;
        return this;
    }

    /**
     * Writes a string value, or {@code null} for the JSON literal {@code null}.
     */
    public JsonWriter value(String value) {
        if (value == null) {
            return nullValue();
        }
        beforeValue();
        writeString(value);
        return this;
    }

    /**
     * Writes a boolean value.
     */
    public JsonWriter value(boolean value) {
        beforeValue();
        var buffer = this.buffer;
        var size = this.size;
        if (value) {
            if (size + 4 > buffer.length) {
                throw overflow(buffer);
            }
            buffer[size] = 't';
            buffer[size + 1] = 'r';
            buffer[size + 2] = 'u';
            buffer[size + 3] = 'e';
            this.size = size + 4;
        } else {
            if (size + 5 > buffer.length) {
                throw overflow(buffer);
            }
            buffer[size] = 'f';
            buffer[size + 1] = 'a';
            buffer[size + 2] = 'l';
            buffer[size + 3] = 's';
            buffer[size + 4] = 'e';
            this.size = size + 5;
        }
        return this;
    }

    /**
     * Writes an integer value.
     */
    public JsonWriter value(long value) {
        beforeValue();
        writeLong(value);
        return this;
    }

    /**
     * Writes a finite floating-point value.
     *
     * @throws IllegalArgumentException if {@code value} is NaN or infinite, which JSON cannot represent
     */
    public JsonWriter value(double value) {
        if (!Double.isFinite(value)) {
            throw new IllegalArgumentException("JSON cannot represent the non-finite number " + value);
        }
        beforeValue();
        writeAscii(Double.toString(value));
        return this;
    }

    /**
     * Writes the JSON literal {@code null}.
     */
    public JsonWriter nullValue() {
        beforeValue();
        var buffer = this.buffer;
        var size = this.size;
        if (size + 4 > buffer.length) {
            throw overflow(buffer);
        }
        buffer[size] = 'n';
        buffer[size + 1] = 'u';
        buffer[size + 2] = 'l';
        buffer[size + 3] = 'l';
        this.size = size + 4;
        return this;
    }

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    public JsonWriter field(String name, String value) {
        return name(name).value(value);
    }

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    public JsonWriter field(String name, boolean value) {
        return name(name).value(value);
    }

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    public JsonWriter field(String name, long value) {
        return name(name).value(value);
    }

    /**
     * Convenience for {@code name(name).value(value)}.
     */
    public JsonWriter field(String name, double value) {
        return name(name).value(value);
    }

    /**
     * Returns the document as UTF-8 bytes (JSON's canonical encoding).
     */
    public byte[] toByteArray() {
        return Arrays.copyOf(buffer, size);
    }

    /**
     * Returns the document encoded in {@code charset}. UTF-8 is returned directly from the byte buffer; any
     * other charset is transcoded.
     */
    public byte[] toByteArray(Charset charset) {
        return charset.equals(UTF_8) ? toByteArray() : toString().getBytes(charset);
    }

    /**
     * The number of UTF-8 bytes written so far.
     */
    public int size() {
        return size;
    }

    /**
     * Copies the document's UTF-8 bytes into {@code destination} at {@code offset}, allocating nothing; returns
     * the next free index.
     */
    public int toByteArray(byte[] destination, int offset) {
        System.arraycopy(buffer, 0, destination, offset, size);
        return offset + size;
    }

    /**
     * Returns the document written so far as a string.
     */
    @Override
    public String toString() {
        return new String(buffer, 0, size, UTF_8);
    }

    private JsonWriter open(boolean isObject, byte bracket) {
        beforeValue();
        if (depth == 63) {
            throw new IllegalStateException("nesting deeper than 63 levels");
        }
        depth++;
        var bit = 1L << depth;
        if (isObject) {
            objectMask |= bit;
        } else {
            objectMask &= ~bit;
        }
        nonemptyMask &= ~bit;
        append(bracket);
        return this;
    }

    private void beforeValue() {
        if (afterName) {
            afterName = false;
            nonemptyMask |= 1L << depth;
            return;
        }
        if (depth == 0) {
            if ((nonemptyMask & 1L) != 0) {
                throw new IllegalStateException("a JSON document has a single root value");
            }
            nonemptyMask |= 1L;
            return;
        }
        var bit = 1L << depth;
        if ((objectMask & bit) != 0) {
            throw new IllegalStateException("a value inside an object must be preceded by name(...)");
        }
        if ((nonemptyMask & bit) != 0) {
            append((byte) ',');
        } else {
            nonemptyMask |= bit;
        }
    }

    /**
     * Writes a quoted, escaped JSON string.
     *
     * <p>Long strings are scanned for the first character needing an escape or UTF-8 expansion, and the clean
     * ASCII prefix is bulk-copied with {@link String#getBytes(int, int, byte[], int)} — deprecated because it
     * truncates each {@code char} to its low byte, which is exactly a memcpy for Latin-1 coded strings and is
     * lossless here because every character in the copied range was just verified to be below 0x80. Short
     * strings skip the scan; anything after the first special character is encoded a character at a time
     * (measured faster than run-tracking on escape-heavy and non-ASCII content).
     *
     * <p>Every capacity check requires no more than the bytes the following stores actually write, so a buffer
     * sized exactly by {@link JsonSizer} never fails one.
     */
    @SuppressWarnings("deprecation")
    private void writeString(String value) {
        var buffer = this.buffer;
        var size = this.size;
        var length = value.length();
        if (size + length + 2 > buffer.length) {
            throw overflow(buffer);
        }
        buffer[size++] = '"';
        if (length < BULK_COPY_THRESHOLD) {
            size = writeStringSlow(value, 0, length, buffer, size);
        } else {
            var i = 0;
            while (i < length) {
                var c = value.charAt(i);
                if (c >= 0x80 || ESCAPE[c] != 0) {
                    break;
                }
                i++;
            }
            value.getBytes(0, i, buffer, size);
            size += i;
            if (i < length) {
                size = writeStringSlow(value, i, length, buffer, size);
            }
        }
        if (size + 1 > buffer.length) {
            throw overflow(buffer);
        }
        buffer[size] = '"';
        this.size = size + 1;
    }

    /**
     * Encodes {@code value} from index {@code i} a character at a time: plain ASCII as-is, escapes per
     * {@link #ESCAPE}, everything else as UTF-8, with an unpaired surrogate becoming the replacement character
     * so the output is always valid UTF-8. Returns the new size.
     */
    private static int writeStringSlow(String value, int i, int length, byte[] buffer, int size) {
        for (; i < length; i++) {
            var c = value.charAt(i);
            if (c < 0x80) {
                var escape = ESCAPE[c];
                if (escape == 0) {
                    buffer[size++] = (byte) c;
                } else if (escape > 0) {
                    if (size + 2 > buffer.length) {
                        throw overflow(buffer);
                    }
                    buffer[size] = '\\';
                    buffer[size + 1] = escape;
                    size += 2;
                } else {
                    if (size + 6 > buffer.length) {
                        throw overflow(buffer);
                    }
                    buffer[size] = '\\';
                    buffer[size + 1] = 'u';
                    buffer[size + 2] = '0';
                    buffer[size + 3] = '0';
                    buffer[size + 4] = HEX[(c >> 4) & 0xF];
                    buffer[size + 5] = HEX[c & 0xF];
                    size += 6;
                }
            } else {
                int codePoint;
                if (Character.isHighSurrogate(c) && i + 1 < length && Character.isLowSurrogate(value.charAt(i + 1))) {
                    codePoint = Character.toCodePoint(c, value.charAt(i + 1));
                    i++;
                } else if (c >= 0xD800 && c <= 0xDFFF) {
                    codePoint = 0xFFFD;
                } else {
                    codePoint = c;
                }
                if (codePoint < 0x800) {
                    if (size + 2 > buffer.length) {
                        throw overflow(buffer);
                    }
                    buffer[size] = (byte) (0xC0 | (codePoint >> 6));
                    buffer[size + 1] = (byte) (0x80 | (codePoint & 0x3F));
                    size += 2;
                } else if (codePoint < 0x10000) {
                    if (size + 3 > buffer.length) {
                        throw overflow(buffer);
                    }
                    buffer[size] = (byte) (0xE0 | (codePoint >> 12));
                    buffer[size + 1] = (byte) (0x80 | ((codePoint >> 6) & 0x3F));
                    buffer[size + 2] = (byte) (0x80 | (codePoint & 0x3F));
                    size += 3;
                } else {
                    if (size + 4 > buffer.length) {
                        throw overflow(buffer);
                    }
                    buffer[size] = (byte) (0xF0 | (codePoint >> 18));
                    buffer[size + 1] = (byte) (0x80 | ((codePoint >> 12) & 0x3F));
                    buffer[size + 2] = (byte) (0x80 | ((codePoint >> 6) & 0x3F));
                    buffer[size + 3] = (byte) (0x80 | (codePoint & 0x3F));
                    size += 4;
                }
            }
        }
        return size;
    }

    /**
     * Bulk-copies a string of pure ASCII (the number literals produced by {@link Double#toString}); see
     * {@link #writeString} for why the deprecated copy is exact.
     */
    @SuppressWarnings("deprecation")
    private void writeAscii(String ascii) {
        var length = ascii.length();
        ensureCapacity(length);
        ascii.getBytes(0, length, buffer, size);
        size += length;
    }

    /**
     * Encodes {@code value} in decimal: length precomputed from the bit count (so digits are written straight
     * into place, never reversed), then digits emitted backwards two at a time from {@link #PAIRS}.
     */
    private void writeLong(long value) {
        var buffer = this.buffer;
        var size = this.size;
        if (value == Long.MIN_VALUE) {
            if (size + 20 > buffer.length) {
                throw overflow(buffer);
            }
            System.arraycopy(MIN_LONG, 0, buffer, size, 20);
            this.size = size + 20;
            return;
        }
        var negative = value < 0;
        if (negative) {
            value = -value;
        }
        int digits;
        if (value == 0) {
            digits = 1;
        } else {
            var guess = (64 - Long.numberOfLeadingZeros(value)) * 1233 >>> 12;
            digits = guess + (value >= POW10[guess] ? 1 : 0);
        }
        var end = size + digits + (negative ? 1 : 0);
        if (end > buffer.length) {
            throw overflow(buffer);
        }
        if (negative) {
            buffer[size] = '-';
        }
        var pos = end;
        while (value >= 100) {
            var quotient = value / 100;
            var pair = (int) (value - quotient * 100) << 1;
            buffer[--pos] = PAIRS[pair + 1];
            buffer[--pos] = PAIRS[pair];
            value = quotient;
        }
        if (value < 10) {
            buffer[--pos] = (byte) ('0' + (int) value);
        } else {
            var pair = (int) value << 1;
            buffer[--pos] = PAIRS[pair + 1];
            buffer[--pos] = PAIRS[pair];
        }
        this.size = end;
    }

    private void append(byte b) {
        ensureCapacity(1);
        buffer[size++] = b;
    }

    private void ensureCapacity(int extra) {
        if (size + extra > buffer.length) {
            throw overflow(buffer);
        }
    }

    private static IllegalStateException overflow(byte[] buffer) {
        return new IllegalStateException("JsonWriter capacity " + buffer.length + " exceeded");
    }
}
