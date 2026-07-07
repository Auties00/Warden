package com.github.auties00.warden.hybrid.tunnel;
import com.github.auties00.warden.hybrid.crypto.HybridTunnelCrypter;
import com.github.auties00.warden.util.CborWriter;
import com.github.auties00.warden.webauthn.Ctap2;

import com.github.auties00.warden.exception.PasskeyNoCredentialException;
import com.github.auties00.warden.PasskeyRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Verifies the transport-independent CTAP-over-tunnel framing in {@link HybridTunnel}: a request frame carries
 * the {@code MessageType} and command bytes and survives the tunnel cipher, a success response parses, and a
 * CTAP error status maps to the right exception.
 */
class HybridTunnelTest {
    private static PasskeyRequest request() {
        return new PasskeyRequest("example.com", new byte[]{1, 2, 3}, "https://example.com");
    }

    @Test
    @DisplayName("a get-assertion frame is CTAP-typed and survives the tunnel cipher")
    void frameRoundTrips() {
        var frame = HybridTunnel.frameGetAssertion(request(), new byte[32]);
        assertEquals(1, frame[0] & 0xFF, "MessageType.CTAP");
        assertEquals(Ctap2.GET_ASSERTION, frame[1] & 0xFF);

        var keyA = new byte[32];
        var keyB = new byte[32];
        for (var i = 0; i < 32; i++) {
            keyA[i] = (byte) (i + 1);
            keyB[i] = (byte) (100 - i);
        }
        var writer = new HybridTunnelCrypter(keyA, keyB);
        var reader = new HybridTunnelCrypter(keyB, keyA);
        assertArrayEquals(frame, reader.decrypt(writer.encrypt(frame)));
    }

    @Test
    @DisplayName("a success response frame parses into the assertion")
    void parsesSuccess() throws Exception {
        var credentialId = new byte[]{10, 20, 30};
        var authData = new byte[]{40, 50};
        var signature = new byte[]{60, 70, 80};
        var userId = new byte[]{90};

        var body = new CborWriter(64)
                .writeMapHeader(4)
                .writeUnsigned(1)
                .writeMapHeader(2)
                .writeText("id").writeBytes(credentialId)
                .writeText("type").writeText("public-key")
                .writeUnsigned(2).writeBytes(authData)
                .writeUnsigned(3).writeBytes(signature)
                .writeUnsigned(4)
                .writeMapHeader(1)
                .writeText("id").writeBytes(userId)
                .toByteArray();
        var frame = new byte[body.length + 2];
        frame[0] = 1; // MessageType.CTAP
        frame[1] = 0; // CTAP2_OK
        System.arraycopy(body, 0, frame, 2, body.length);

        var clientDataJson = "{\"type\":\"webauthn.get\"}".getBytes(UTF_8);
        var assertion = HybridTunnel.parseGetAssertion(frame, request(), clientDataJson);
        assertArrayEquals(credentialId, assertion.credentialId());
        assertArrayEquals(authData, assertion.authenticatorData());
        assertArrayEquals(signature, assertion.signature());
        assertArrayEquals(userId, assertion.userHandle());
        assertArrayEquals(clientDataJson, assertion.clientDataJson());
    }

    @Test
    @DisplayName("a CTAP error status maps to the matching exception")
    void errorStatus() {
        var frame = new byte[]{1, (byte) 0x2e}; // CTAP, CTAP2_ERR_NO_CREDENTIALS
        assertThrows(PasskeyNoCredentialException.class,
                () -> HybridTunnel.parseGetAssertion(frame, request(), new byte[0]));
    }
}
