package com.github.auties00.warden.hybrid.qr;

import java.io.ByteArrayOutputStream;

/**
 * Test-only inverse of {@link Fido2Qr#encodeDigits(byte[])}: decodes a {@code FIDO:/} digit string back into its
 * bytes so a test can round-trip a QR payload the client built. The production client only ever encodes (the
 * phone is what decodes), so this lives with the tests rather than in {@code Fido2Qr}.
 */
public final class QrDigits {
    private static final String PREFIX = "FIDO:/";
    private static final int[] PARTIAL_CHUNK_DIGITS = {0, 3, 5, 8, 10, 13, 15};
    private static final int FULL_CHUNK_BYTES = 7;
    private static final int FULL_CHUNK_DIGITS = 17;

    private QrDigits() {
        throw new AssertionError("No instances");
    }

    public static byte[] decode(String qr) {
        if (!qr.startsWith(PREFIX)) {
            throw new IllegalArgumentException("not a FIDO:/ QR payload");
        }
        var digits = qr.substring(PREFIX.length());
        var out = new ByteArrayOutputStream();
        var position = 0;
        while (position < digits.length()) {
            var remaining = digits.length() - position;
            int width;
            int chunkBytes;
            if (remaining >= FULL_CHUNK_DIGITS) {
                width = FULL_CHUNK_DIGITS;
                chunkBytes = FULL_CHUNK_BYTES;
            } else {
                width = remaining;
                chunkBytes = bytesForDigits(remaining);
            }
            var value = Long.parseUnsignedLong(digits.substring(position, position + width));
            for (var i = 0; i < chunkBytes; i++) {
                out.write((int) (value >>> (8 * i)) & 0xFF);
            }
            position += width;
        }
        return out.toByteArray();
    }

    private static int bytesForDigits(int digitCount) {
        for (var bytes = 1; bytes < PARTIAL_CHUNK_DIGITS.length; bytes++) {
            if (PARTIAL_CHUNK_DIGITS[bytes] == digitCount) {
                return bytes;
            }
        }
        throw new IllegalArgumentException("invalid trailing chunk width: " + digitCount);
    }
}
