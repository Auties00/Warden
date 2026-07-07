package com.github.auties00.warden.webauthn;

import com.github.auties00.warden.util.JsonSink;
import com.github.auties00.warden.util.JsonSizer;
import com.github.auties00.warden.util.JsonWriter;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HexFormat;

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
public final class ClientData {
    private static final System.Logger LOG = Log.get(ClientData.class);
    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();
    private static final String SHA_256 = "SHA-256";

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
    public static byte[] build(byte[] challenge, String origin) {
        var encodedChallenge = BASE64URL.encodeToString(challenge);
        var sizer = new JsonSizer();
        encode(sizer, encodedChallenge, origin);
        var json = new JsonWriter(sizer.size());
        encode(json, encodedChallenge, origin);
        LOG.log(Level.TRACE, () -> "Built clientDataJSON: " + json);
        return json.toByteArray();
    }

    private static void encode(JsonSink json, String encodedChallenge, String origin) {
        json.beginObject()
                .field("type", "webauthn.get")
                .field("challenge", encodedChallenge)
                .field("origin", origin)
                .field("crossOrigin", false)
                .endObject();
    }

    /**
     * Returns the SHA-256 of the given bytes.
     *
     * @param data the bytes to hash
     * @return the 32-byte digest
     * @throws IllegalStateException if the SHA-256 algorithm is unavailable, which no conformant JRE permits
     */
    public static byte[] sha256(byte[] data) {
        try {
            var digest = MessageDigest.getInstance(SHA_256).digest(data);
            LOG.log(Level.TRACE, () -> "SHA-256 of clientDataJSON (" + digest.length + " bytes): "
                    + HexFormat.of().formatHex(digest));
            return digest;
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
