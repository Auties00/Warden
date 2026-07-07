package com.github.auties00.warden.webauthn;

import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.util.CborReader;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;

/**
 * The CTAP2 {@code authenticatorGetAssertion} response, as a record that reads itself from CBOR: key {@code 1}
 * is the selected credential (whose {@code "id"} is the credential id), {@code 2} the authenticator data,
 * {@code 3} the signature, and {@code 4} the user entity (whose {@code "id"} is the user handle). Keys it does
 * not model are skipped.
 */
public record Ctap2GetAssertionResponse(byte[] credentialId, byte[] authenticatorData, byte[] signature,
                                        byte[] userHandle) {
    private static final System.Logger LOG = Log.get(Ctap2GetAssertionResponse.class);

    // authenticatorGetAssertion response keys, and the credential/user "id" descriptor key.
    private static final int PARAM_CREDENTIAL = 1;
    private static final int PARAM_AUTH_DATA = 2;
    private static final int PARAM_SIGNATURE = 3;
    private static final int PARAM_USER = 4;
    private static final String KEY_ID = "id";

    /**
     * Reads a response from CBOR bytes, mapping a malformed encoding to a {@link PasskeyFailedException}.
     */
    public static Ctap2GetAssertionResponse decode(byte[] cbor) throws PasskeyException {
        return decode(cbor, 0);
    }

    /**
     * Reads a response starting at {@code offset} in {@code cbor}, so a caller can skip a framing prefix
     * without copying it away. Maps a malformed encoding to a {@link PasskeyFailedException}.
     */
    public static Ctap2GetAssertionResponse decode(byte[] cbor, int offset) throws PasskeyException {
        LOG.log(Level.DEBUG, () -> "Parsing getAssertion response from " + (cbor.length - offset) + " CBOR byte(s)");
        try {
            return read(new CborReader(cbor, offset));
        } catch (RuntimeException malformed) {
            throw new PasskeyFailedException("malformed getAssertion response", malformed);
        }
    }

    /**
     * Maps this response to a {@link PasskeyAssertion}, falling back to the request's single allow-list
     * credential id when the authenticator did not echo one.
     *
     * @throws PasskeyException if the response has no credential id, authenticator data, or signature
     */
    public PasskeyAssertion toAssertion(PasskeyRequest request, byte[] clientDataJson) throws PasskeyException {
        var allowList = request.allowedCredentialIds();
        var credential = credentialId;
        if (credential == null && allowList.length > 0) {
            credential = allowList[0];
        }
        if (credential == null) {
            throw new PasskeyFailedException("the authenticator returned no credential id");
        }
        if (authenticatorData == null || signature == null) {
            throw new PasskeyFailedException("the authenticator returned an incomplete assertion");
        }
        var assertion = new PasskeyAssertion(credential, authenticatorData, clientDataJson, signature, userHandle, null);
        LOG.log(Level.DEBUG, () -> "Parsed assertion for rpId=" + request.relyingPartyId() + ": " + assertion);
        return assertion;
    }

    private static Ctap2GetAssertionResponse read(CborReader reader) {
        byte[] credentialId = null;
        byte[] authenticatorData = null;
        byte[] signature = null;
        byte[] userHandle = null;
        var entries = reader.readMapHeader();
        for (var i = 0; i < entries; i++) {
            switch ((int) reader.readUnsigned()) {
                case PARAM_CREDENTIAL -> credentialId = readId(reader);
                case PARAM_AUTH_DATA -> authenticatorData = reader.readByteString();
                case PARAM_SIGNATURE -> signature = reader.readByteString();
                case PARAM_USER -> userHandle = readId(reader);
                default -> reader.skipValue();
            }
        }
        return new Ctap2GetAssertionResponse(credentialId, authenticatorData, signature, userHandle);
    }

    /**
     * Reads a credential/user map and returns its {@code "id"} byte string, or {@code null} if absent.
     */
    private static byte[] readId(CborReader reader) {
        byte[] id = null;
        var entries = reader.readMapHeader();
        for (var i = 0; i < entries; i++) {
            if (reader.readTextString().equals(KEY_ID)) {
                id = reader.readByteString();
            } else {
                reader.skipValue();
            }
        }
        return id;
    }
}
