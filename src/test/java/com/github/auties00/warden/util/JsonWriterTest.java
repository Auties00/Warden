package com.github.auties00.warden.util;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies {@link JsonWriter}'s output and its structural validation, which the bitmask scope tracking must
 * enforce exactly as an explicit scope stack would.
 */
class JsonWriterTest {
    @Test
    @DisplayName("a representative document round-trips to the expected JSON")
    void output() {
        var writer = new JsonWriter(1 << 10)
                .beginObject()
                .field("type", "webauthn.get")
                .field("crossOrigin", false)
                .field("timeout", 300_000L)
                .field("negative", -42L)
                .field("ratio", 1.5d)
                .name("nothing").nullValue()
                .beginArray("ids").value("Cg").value("Cww").endArray()
                .endObject();
        assertEquals("{\"type\":\"webauthn.get\",\"crossOrigin\":false,\"timeout\":300000,\"negative\":-42,"
                + "\"ratio\":1.5,\"nothing\":null,\"ids\":[\"Cg\",\"Cww\"]}", writer.toString());
    }

    @Test
    @DisplayName("escapes and UTF-8 encode exactly")
    void escapes() {
        var writer = new JsonWriter(1 << 10)
                .beginObject()
                .field("mix", "a\"b\\c\nd" + (char) 0x01 + "e")
                .field("wide", "é中😀")
                .endObject();
        assertEquals("{\"mix\":\"a\\\"b\\\\c\\nd\\u0001e\",\"wide\":\"é中😀\"}", writer.toString());
    }

    @Test
    @DisplayName("structural misuse throws")
    void validation() {
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).endObject());
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).beginArray().endObject());
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).beginObject().endArray());
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).beginObject().value("noName"));
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).beginArray().name("inArray"));
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).name("atRoot"));
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).beginObject().name("a").name("b"));
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).beginObject().name("dangling").endObject());
        assertThrows(IllegalStateException.class, () -> new JsonWriter(64).value(1L).value(2L));
        assertThrows(NullPointerException.class, () -> new JsonWriter(64).beginObject().name(null));
        assertThrows(IllegalArgumentException.class, () -> new JsonWriter(64).value(Double.NaN));
    }

    @Test
    @DisplayName("an undersized buffer throws instead of writing out of bounds")
    void overflow() {
        var writer = new JsonWriter(4).beginObject();
        assertThrows(IllegalStateException.class, () -> writer.field("name", "value"));
    }

    @Test
    @DisplayName("63 nesting levels fit in the bitmask scopes, the 64th throws")
    void depthLimit() {
        var writer = new JsonWriter(128);
        for (var i = 0; i < 63; i++) {
            writer.beginArray();
        }
        assertThrows(IllegalStateException.class, writer::beginArray);
        var sizer = new JsonSizer();
        for (var i = 0; i < 63; i++) {
            sizer.beginArray();
        }
        assertThrows(IllegalStateException.class, sizer::beginArray);
    }

    @Test
    @DisplayName("long values cover every digit count")
    void longs() {
        var writer = new JsonWriter(1 << 10).beginArray();
        var expected = new StringBuilder("[");
        for (var value = 1L; value <= Long.MAX_VALUE / 10; value *= 10) {
            writer.value(value).value(-value).value(value - 1);
            expected.append(value).append(',').append(-value).append(',').append(value - 1).append(',');
        }
        writer.value(Long.MAX_VALUE).value(Long.MIN_VALUE).endArray();
        expected.append(Long.MAX_VALUE).append(',').append(Long.MIN_VALUE).append(']');
        assertEquals(expected.toString(), writer.toString());
    }
}
