package com.github.auties00.warden.internal;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * Builds the WebAuthn {@code clientDataJSON} a {@code navigator.credentials.get} ceremony signs over, and
 * hashes it, without pulling in a JSON dependency.
 *
 * <p>The platform credential services accept the {@code clientDataJSON} as opaque bytes (Windows hashes it
 * internally; libfido2 is handed the hash directly), so Warden constructs the canonical object itself:
 * {@snippet lang = "json":
 * {"type":"webauthn.get","challenge":"<base64url(challenge)>","origin":"<origin>","crossOrigin":false}
 * }
 */
final class ClientData {
    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    /**
     * Prevents instantiation of this static helper.
     */
    private ClientData() {
        throw new AssertionError("No instances");
    }

    /**
     * Builds the UTF-8 {@code clientDataJSON} bytes for a {@code webauthn.get} ceremony.
     *
     * @param challenge the raw server challenge bytes
     * @param origin    the origin to declare
     * @return the UTF-8 encoded {@code clientDataJSON}
     */
    static byte[] build(byte[] challenge, String origin) {
        var json = new StringBuilder(96)
                .append("{\"type\":\"webauthn.get\",\"challenge\":\"")
                .append(BASE64URL.encodeToString(challenge))
                .append("\",\"origin\":\"");
        escapeInto(json, origin);
        json.append("\",\"crossOrigin\":false}");
        return json.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Returns the SHA-256 of the given bytes.
     *
     * @param data the bytes to hash
     * @return the 32-byte digest
     * @throws IllegalStateException if the SHA-256 algorithm is unavailable, which no conformant JRE permits
     */
    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    /**
     * Appends {@code value} to {@code out}, escaping the characters JSON strings require to be escaped.
     *
     * @param out   the builder to append to
     * @param value the raw string
     */
    private static void escapeInto(StringBuilder out, String value) {
        for (var i = 0; i < value.length(); i++) {
            var c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
    }
}
