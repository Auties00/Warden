package com.github.auties00.warden.util;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.function.Consumer;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Verifies {@link JsonSizer} counts exactly the bytes {@link JsonWriter} emits. The no-resize {@code JsonWriter}
 * is sized from the {@code JsonSizer} result, so any mismatch would throw (undercount) or waste space (overcount)
 * at runtime.
 */
class JsonSizerTest {
    private static void assertSizeMatches(Consumer<JsonSink> document) {
        var sizer = new JsonSizer();
        document.accept(sizer);
        var writer = new JsonWriter(1 << 16);
        document.accept(writer);
        assertEquals(writer.toByteArray().length, sizer.size(), () -> "size mismatch for " + writer);
        assertEquals(writer.toString().getBytes(UTF_8).length, sizer.size());
        // The production pattern: an exactly-sized writer must fit the document without throwing.
        var exact = new JsonWriter(sizer.size());
        document.accept(exact);
        assertEquals(sizer.size(), exact.size());
    }

    @Test
    @DisplayName("a flat object of every value kind")
    void flatObject() {
        assertSizeMatches(json -> json.beginObject()
                .field("type", "webauthn.get")
                .field("count", 120000L)
                .field("negative", -42L)
                .field("min", Long.MIN_VALUE)
                .field("flag", true)
                .field("off", false)
                .name("nothing").nullValue()
                .endObject());
    }

    @Test
    @DisplayName("nested objects and arrays via the named-begin overloads")
    void nested() {
        assertSizeMatches(json -> json.beginObject()
                .beginObject("publicKey")
                .field("rpId", "example.com")
                .beginArray("allowCredentials")
                .beginObject().field("type", "public-key").field("id", "Cg").endObject()
                .beginObject().field("type", "public-key").field("id", "Cww").endObject()
                .endArray()
                .beginObject("extensions").beginObject("prf").beginObject("eval")
                .field("first", "CQk")
                .endObject().endObject().endObject()
                .endObject()
                .endObject());
    }

    @Test
    @DisplayName("strings that need every kind of escape and UTF-8 width")
    void escapesAndUtf8() {
        // NUL, SOH, and US: control characters that take the 6-character \\u00XX escape.
        var otherControls = "" + (char) 0x00 + (char) 0x01 + (char) 0x1f;
        assertSizeMatches(json -> json.beginObject()
                .field("quote", "a\"b\\c")
                .field("simpleEscapes", "\b\f\n\r\t")
                .field("otherControls", otherControls)
                .field("twoByte", "éЖ")        // é, Ж
                .field("threeByte", "€中")       // €, 中
                .field("surrogatePair", "x😀y") // 😀
                .field("loneHighSurrogate", "x\uD83Dy")
                .field("loneLowSurrogate", "x\uDE00y")
                .endObject());
    }

    @Test
    @DisplayName("an array of edge-case numbers")
    void numbers() {
        assertSizeMatches(json -> json.beginArray()
                .value(0L).value(9L).value(10L).value(-1L).value(Long.MAX_VALUE).value(Long.MIN_VALUE)
                .value(1.5d).value(-0.25d)
                .endArray());
    }
}
