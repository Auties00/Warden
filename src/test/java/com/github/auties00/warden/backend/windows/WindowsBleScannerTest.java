package com.github.auties00.warden.backend.windows;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * Verifies the pure-Java GUID machinery {@link WindowsBleScanner} relies on: the RFC 4122 v5 computation (against
 * the RFC's own example) and the canonical-to-Windows-struct byte layout. The COM/WinRT plumbing itself can only
 * be exercised on Windows with a phone.
 */
class WindowsBleScannerTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    @DisplayName("UUID v5 matches the RFC 4122 name-based example (DNS namespace, python.org)")
    void uuidV5MatchesRfcExample() {
        // RFC 4122 §A: uuid5(NAMESPACE_DNS, "python.org") = 886313e1-3b8a-5372-9b90-0c9aee199e5d
        var namespaceDns = HEX.parseHex("6ba7b8109dad11d180b400c04fd430c8");
        var expected = HEX.parseHex("886313e13b8a53729b900c9aee199e5d");
        assertArrayEquals(expected, WindowsBleScanner.uuidV5(namespaceDns, "python.org".getBytes(UTF_8)));
    }

    @Test
    @DisplayName("a canonical GUID is byte-swapped into the Windows struct layout")
    void guidStructLayout() {
        // IID_IUnknown {00000000-0000-0000-C000-000000000046}: Data1/2/3 are zero, Data4 is verbatim.
        assertArrayEquals(HEX.parseHex("0000000000000000c000000000000046"),
                WindowsBleScanner.guidBytes("00000000-0000-0000-C000-000000000046"));
        // A non-trivial Data1..3 must be little-endian: a6ac336f-f3d3-4297-...
        var watcher = WindowsBleScanner.guidBytes("A6AC336F-F3D3-4297-8D6C-C81EA6623F40");
        assertArrayEquals(HEX.parseHex("6f33aca6d3f397428d6cc81ea6623f40"), watcher);
    }
}
