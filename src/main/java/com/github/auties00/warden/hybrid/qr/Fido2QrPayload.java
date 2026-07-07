package com.github.auties00.warden.hybrid.qr;

import com.github.auties00.warden.util.CborReader;
import com.github.auties00.warden.util.CborSink;
import com.github.auties00.warden.util.CborSizer;
import com.github.auties00.warden.util.CborWriter;

/**
 * The CBOR map a caBLE {@code FIDO:/} QR carries, as a record that serialises and reads itself: key {@code 0} is
 * the client's compressed P-256 identity public key, {@code 1} the 16-byte QR secret, {@code 2} the number of
 * tunnel-server domains the client knows, {@code 3} the current Unix time, {@code 4} whether the client offers
 * to store linking information, and {@code 5} the request type ({@code "ga"} for get-assertion).
 */
public record Fido2QrPayload(byte[] publicKey, byte[] secret, int knownDomains, long timestampSeconds,
                             boolean supportsLinking, String requestType) {
    private static final int KEY_PUBLIC_KEY = 0;
    private static final int KEY_SECRET = 1;
    private static final int KEY_KNOWN_DOMAINS = 2;
    private static final int KEY_TIMESTAMP = 3;
    private static final int KEY_SUPPORTS_LINKING = 4;
    private static final int KEY_REQUEST_TYPE = 5;
    private static final int ENTRY_COUNT = 6;

    /**
     * Serialises this payload to a new array holding its canonical CBOR map.
     */
    public byte[] toByteArray() {
        var writer = new CborWriter(byteSize());
        encode(writer);
        return writer.toByteArray();
    }

    /**
     * The serialised length in bytes, measured with {@link CborSizer} without encoding.
     */
    public int byteSize() {
        var sizer = new CborSizer();
        encode(sizer);
        return sizer.size();
    }

    /**
     * Writes the CBOR map into {@code destination} at {@code offset}, allocating nothing; returns the next free
     * index.
     */
    public int toByteArray(byte[] destination, int offset) {
        var writer = new CborWriter(byteSize());
        encode(writer);
        return writer.toByteArray(destination, offset);
    }

    private void encode(CborSink sink) {
        sink.writeMapHeader(ENTRY_COUNT)
                .writeUnsigned(KEY_PUBLIC_KEY).writeBytes(publicKey)
                .writeUnsigned(KEY_SECRET).writeBytes(secret)
                .writeUnsigned(KEY_KNOWN_DOMAINS).writeUnsigned(knownDomains)
                .writeUnsigned(KEY_TIMESTAMP).writeUnsigned(timestampSeconds)
                .writeUnsigned(KEY_SUPPORTS_LINKING).writeBool(supportsLinking)
                .writeUnsigned(KEY_REQUEST_TYPE).writeText(requestType);
    }

    /**
     * Reads a payload from its CBOR map bytes, skipping any keys it does not model.
     */
    public static Fido2QrPayload decode(byte[] cbor) {
        return decode(cbor, 0);
    }

    /**
     * Reads a payload starting at {@code offset} in {@code cbor}, so a caller can skip a framing prefix without
     * copying it away.
     */
    public static Fido2QrPayload decode(byte[] cbor, int offset) {
        return read(new CborReader(cbor, offset));
    }

    private static Fido2QrPayload read(CborReader reader) {
        byte[] publicKey = null;
        byte[] secret = null;
        var knownDomains = 0;
        var timestampSeconds = 0L;
        var supportsLinking = false;
        String requestType = null;
        var entries = reader.readMapHeader();
        for (var i = 0; i < entries; i++) {
            switch ((int) reader.readUnsigned()) {
                case KEY_PUBLIC_KEY -> publicKey = reader.readByteString();
                case KEY_SECRET -> secret = reader.readByteString();
                case KEY_KNOWN_DOMAINS -> knownDomains = (int) reader.readUnsigned();
                case KEY_TIMESTAMP -> timestampSeconds = reader.readUnsigned();
                case KEY_SUPPORTS_LINKING -> supportsLinking = reader.readBoolean();
                case KEY_REQUEST_TYPE -> requestType = reader.readTextString();
                default -> reader.skipValue();
            }
        }
        return new Fido2QrPayload(publicKey, secret, knownDomains, timestampSeconds, supportsLinking, requestType);
    }
}
