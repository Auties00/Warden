package com.github.auties00.warden.hybrid.qr;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Builds the {@code FIDO:/…} QR payload the client shows to start a hybrid (caBLE v2) transaction.
 *
 * <p>The QR carries a CBOR map, key {@code 0} the client's compressed P-256 identity public key, {@code 1} the
 * 16-byte QR secret, {@code 2} the number of tunnel-server domains the client knows, {@code 3} the current Unix
 * time, {@code 4} whether the client offers to store linking information, {@code 5} the request type
 * ({@code "ga"} for get-assertion), which is then rendered as decimal digits: each 7-byte little-endian chunk
 * becomes 17 zero-padded digits (a trailing partial chunk of 1-6 bytes becomes 3, 5, 8, 10, 13, or 15 digits),
 * prefixed with {@code FIDO:/}.
 */
public final class Fido2Qr {
    private static final System.Logger LOG = Log.get(Fido2Qr.class);

    private static final String PREFIX = "FIDO:/";
    private static final String REQUEST_TYPE_GET_ASSERTION = "ga";

    /** Digit width of a trailing chunk indexed by its byte count (1-6); a full 7-byte chunk is 17 digits. */
    private static final int[] PARTIAL_CHUNK_DIGITS = {0, 3, 5, 8, 10, 13, 15};
    private static final int FULL_CHUNK_BYTES = 7;
    private static final int FULL_CHUNK_DIGITS = 17;

    private Fido2Qr() {
        throw new AssertionError("No instances");
    }

    /**
     * Builds the {@code FIDO:/…} payload for a get-assertion transaction.
     *
     * @param compressedPublicKey the client's 33-byte compressed P-256 identity public key
     * @param qrSecret            the 16-byte QR secret
     * @param knownDomainCount    how many tunnel-server domains the client can resolve
     * @param unixTimeSeconds     the current time, seconds since the epoch
     * @param supportsLinking     whether the client offers to store linking information
     */
    public static String buildGetAssertionQr(byte[] compressedPublicKey, byte[] qrSecret, int knownDomainCount,
                                      long unixTimeSeconds, boolean supportsLinking) {
        LOG.log(Level.TRACE, () -> "building get-assertion QR: publicKey=" + compressedPublicKey.length
                + " bytes, knownDomains=" + knownDomainCount + ", supportsLinking=" + supportsLinking);
        var payload = new Fido2QrPayload(compressedPublicKey, qrSecret, knownDomainCount, unixTimeSeconds,
                supportsLinking, REQUEST_TYPE_GET_ASSERTION);
        return encodeDigits(payload.toByteArray());
    }

    /**
     * Renders {@code data} as the {@code FIDO:/}-prefixed decimal-digit string, filling an exactly-sized ASCII
     * buffer.
     */
    public static String encodeDigits(byte[] data) {
        // The rendered length is exact: PREFIX + 17 digits per full 7-byte chunk + the trailing chunk's width.
        var length = PREFIX.length() + (data.length / FULL_CHUNK_BYTES) * FULL_CHUNK_DIGITS
                + PARTIAL_CHUNK_DIGITS[data.length % FULL_CHUNK_BYTES];
        var digits = new byte[length];
        var cursor = 0;
        for (var i = 0; i < PREFIX.length(); i++) {
            digits[cursor++] = (byte) PREFIX.charAt(i);
        }
        for (var offset = 0; offset < data.length; offset += FULL_CHUNK_BYTES) {
            var chunk = Math.min(FULL_CHUNK_BYTES, data.length - offset);
            var value = 0L;
            for (var i = chunk - 1; i >= 0; i--) {
                value = (value << 8) | (data[offset + i] & 0xFFL);
            }
            var width = chunk == FULL_CHUNK_BYTES ? FULL_CHUNK_DIGITS : PARTIAL_CHUNK_DIGITS[chunk];
            var rendered = Long.toUnsignedString(value);
            for (var pad = width - rendered.length(); pad > 0; pad--) {
                digits[cursor++] = '0';
            }
            for (var i = 0; i < rendered.length(); i++) {
                digits[cursor++] = (byte) rendered.charAt(i);
            }
        }
        LOG.log(Level.TRACE, () -> "encoded " + data.length + " bytes into " + length + " QR digits");
        return new String(digits, US_ASCII);
    }
}
