/*
I still haven't finished working on Daedalus,
so I hand rolled this quick JSON implementation.
TODO: Switch to daedalus when done if I remember
 */
package com.github.auties00.warden.util;

/**
 * Computes the exact encoded length of a JSON document without producing any bytes, mirroring {@link JsonWriter}
 * item for item: structural characters, separators, escaped and UTF-8 string content, and number digits. A model
 * sizes a buffer through this (via {@link JsonSink}) before encoding into it, so encoding needs no reallocation.
 * Assumes well-formed UTF-16 text; an unpaired surrogate counts as the 3-byte replacement character, exactly what
 * {@link JsonWriter} emits.
 *
 * <p>Measuring trusts the caller's structure ({@link JsonWriter} is the one that validates it), so the only
 * state kept is what separator counting needs: one nonempty bit per nesting level and a pending-name flag,
 * allocating nothing. Like the writer, nesting is limited to 63 levels.
 */
public final class JsonSizer implements JsonSink {
    /**
     * Extra encoded bytes beyond one per {@code char} for each of the 128 ASCII code points: {@code 1} for the
     * two-character escapes, {@code 5} for the six-character Unicode escapes, {@code 0} for everything emitted
     * as-is; mirrors {@link JsonWriter}'s escape table.
     */
    private static final byte[] EXTRA = new byte[128];
    private static final long[] POW10 = new long[19];

    static {
        for (var c = 0; c < 0x20; c++) {
            EXTRA[c] = 5;
        }
        EXTRA['"'] = 1;
        EXTRA['\\'] = 1;
        EXTRA['\b'] = 1;
        EXTRA['\f'] = 1;
        EXTRA['\n'] = 1;
        EXTRA['\r'] = 1;
        EXTRA['\t'] = 1;
        var power = 1L;
        for (var i = 0; i < 19; i++) {
            POW10[i] = power;
            power *= 10;
        }
    }

    private int size;
    /**
     * One bit per nesting level (bit 0 is the document itself), set once the level holds a value, so a sibling
     * knows to count the {@code ','} before it — the same accounting {@link JsonWriter}'s scope machine does.
     */
    private long nonemptyMask;
    private int depth;
    private boolean afterName;

    @Override
    public JsonSizer beginObject() {
        return open();
    }

    @Override
    public JsonSizer beginObject(String name) {
        return name(name).open();
    }

    @Override
    public JsonSizer endObject() {
        return closeScope();
    }

    @Override
    public JsonSizer beginArray() {
        return open();
    }

    @Override
    public JsonSizer beginArray(String name) {
        return name(name).open();
    }

    @Override
    public JsonSizer endArray() {
        return closeScope();
    }

    @Override
    public JsonSizer name(String name) {
        if (!afterName && (nonemptyMask >>> depth & 1) != 0) {
            size += 1; // the ',' before a sibling member
        }
        size += stringLength(name) + 1; // the quoted name and its ':'
        afterName = true;
        return this;
    }

    @Override
    public JsonSizer value(String value) {
        if (value == null) {
            return nullValue();
        }
        beforeValue();
        size += stringLength(value);
        return this;
    }

    @Override
    public JsonSizer value(boolean value) {
        beforeValue();
        size += value ? 4 : 5; // "true" / "false"
        return this;
    }

    @Override
    public JsonSizer value(long value) {
        beforeValue();
        size += longLength(value);
        return this;
    }

    @Override
    public JsonSizer value(double value) {
        if (!Double.isFinite(value)) {
            throw new IllegalArgumentException("JSON cannot represent the non-finite number " + value);
        }
        beforeValue();
        size += Double.toString(value).length();
        return this;
    }

    @Override
    public JsonSizer nullValue() {
        beforeValue();
        size += 4; // "null"
        return this;
    }

    @Override
    public JsonSizer field(String name, String value) {
        return name(name).value(value);
    }

    @Override
    public JsonSizer field(String name, boolean value) {
        return name(name).value(value);
    }

    @Override
    public JsonSizer field(String name, long value) {
        return name(name).value(value);
    }

    @Override
    public JsonSizer field(String name, double value) {
        return name(name).value(value);
    }

    @Override
    public int size() {
        return size;
    }

    private JsonSizer open() {
        beforeValue();
        if (depth == 63) {
            throw new IllegalStateException("nesting deeper than 63 levels");
        }
        depth++;
        nonemptyMask &= ~(1L << depth);
        size += 1; // '{' or '['
        return this;
    }

    private JsonSizer closeScope() {
        depth--;
        size += 1; // '}' or ']'
        return this;
    }

    private void beforeValue() {
        if (afterName) {
            afterName = false;
            nonemptyMask |= 1L << depth;
            return;
        }
        var bit = 1L << depth;
        if ((nonemptyMask & bit) == 0) {
            nonemptyMask |= bit;
        } else if (depth > 0) {
            size += 1; // the ',' before a sibling element (the document root never takes one)
        }
    }

    /**
     * The number of UTF-8 bytes {@link JsonWriter} emits for {@code value}: the two quotes plus each character
     * escaped or UTF-8 encoded exactly as the writer does. Counted as one byte per {@code char} plus the extra
     * bytes escapes and multi-byte encodings add, so the common all-ASCII case adds zeros.
     */
    private static int stringLength(String value) {
        var length = value.length();
        var encoded = length + 2; // one byte per char plus the surrounding quotes
        for (var i = 0; i < length; i++) {
            var c = value.charAt(i);
            if (c < 0x80) {
                encoded += EXTRA[c];
            } else if (c < 0x800) {
                encoded += 1; // 2 UTF-8 bytes for 1 char
            } else {
                if (Character.isHighSurrogate(c) && i + 1 < length && Character.isLowSurrogate(value.charAt(i + 1))) {
                    i++; // 4 UTF-8 bytes for the pair's 2 chars
                }
                encoded += 2; // and 3 bytes for any other char, including an unpaired surrogate's replacement
            }
        }
        return encoded;
    }

    /**
     * The number of ASCII characters (digits plus an optional minus sign) in the decimal form of {@code value},
     * from the bit count and a power-of-ten table rather than division.
     */
    private static int longLength(long value) {
        if (value == Long.MIN_VALUE) {
            return 20; // "-9223372036854775808"
        }
        var sign = 0;
        if (value < 0) {
            sign = 1;
            value = -value;
        }
        if (value == 0) {
            return 1;
        }
        var guess = (64 - Long.numberOfLeadingZeros(value)) * 1233 >>> 12;
        return sign + guess + (value >= POW10[guess] ? 1 : 0);
    }
}
