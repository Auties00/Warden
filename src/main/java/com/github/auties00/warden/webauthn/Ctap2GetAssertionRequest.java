package com.github.auties00.warden.webauthn;

import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.UserVerification;
import com.github.auties00.warden.util.CborSink;
import com.github.auties00.warden.util.CborSizer;
import com.github.auties00.warden.util.CborWriter;
import com.github.auties00.warden.util.Log;

import java.lang.System.Logger.Level;

/**
 * The CTAP2 {@code authenticatorGetAssertion} request, as a record that serialises itself: the command byte
 * followed by the canonically-ordered CBOR parameter map (rpId, {@code clientDataHash}, an optional allow list,
 * and the options map). The wire form is transport-independent; only the framing around it differs per
 * transport (the macOS IOKit security-key path and the hybrid tunnel).
 */
public record Ctap2GetAssertionRequest(PasskeyRequest request, byte[] clientDataHash) {
    private static final System.Logger LOG = Log.get(Ctap2GetAssertionRequest.class);

    // authenticatorGetAssertion request parameter keys.
    private static final int PARAM_RP_ID = 1;
    private static final int PARAM_CLIENT_DATA_HASH = 2;
    private static final int PARAM_ALLOW_LIST = 3;
    private static final int PARAM_OPTIONS = 5;
    // Credential-descriptor and options map keys/values.
    private static final String KEY_ID = "id";
    private static final String KEY_TYPE = "type";
    private static final String TYPE_PUBLIC_KEY = "public-key";
    private static final String OPTION_USER_PRESENCE = "up";
    private static final String OPTION_USER_VERIFICATION = "uv";

    /**
     * Serialises this request to a new array holding its CTAP2 command message (the command byte followed by
     * the CBOR parameters).
     */
    public byte[] toByteArray() {
        var writer = write();
        var message = new byte[1 + writer.size()];
        message[0] = (byte) Ctap2.GET_ASSERTION;
        writer.toByteArray(message, 1);
        return message;
    }

    /**
     * The serialised length in bytes, measured with {@link CborSizer}, without encoding, so a
     * caller can size a framed buffer before {@link #toByteArray(byte[], int)}.
     */
    public int byteSize() {
        var sizer = new CborSizer();
        encode(sizer);
        return 1 + sizer.size();
    }

    /**
     * Writes this request's command message into {@code destination} at {@code offset}, allocating nothing, so a
     * caller can frame it behind a prefix in a single buffer. Returns the next free index.
     */
    public int toByteArray(byte[] destination, int offset) {
        destination[offset] = (byte) Ctap2.GET_ASSERTION;
        return write().toByteArray(destination, offset + 1);
    }

    private CborWriter write() {
        var sizer = new CborSizer();
        encode(sizer);
        var writer = new CborWriter(sizer.size());
        encode(writer);
        LOG.log(Level.TRACE, () -> "getAssertion CBOR command is " + (1 + writer.size()) + " byte(s)");
        return writer;
    }

    private void encode(CborSink sink) {
        var allowList = request.allowedCredentialIds();
        LOG.log(Level.DEBUG, () -> "Building getAssertion for rpId=" + request.relyingPartyId()
                + " with " + allowList.length + " allowed credential(s), uv=" + request.userVerification());
        sink.writeMapHeader(allowList.length > 0 ? 4 : 3)
                .writeUnsigned(PARAM_RP_ID)
                .writeText(request.relyingPartyId())
                .writeUnsigned(PARAM_CLIENT_DATA_HASH)
                .writeBytes(clientDataHash);
        if (allowList.length > 0) {
            sink.writeUnsigned(PARAM_ALLOW_LIST).writeArrayHeader(allowList.length);
            for (var id : allowList) {
                sink.writeMapHeader(2)
                        .writeText(KEY_ID).writeBytes(id)
                        .writeText(KEY_TYPE).writeText(TYPE_PUBLIC_KEY);
            }
        }
        sink.writeUnsigned(PARAM_OPTIONS);
        writeOptions(sink, request.userVerification());
    }

    /**
     * Writes the CTAP2 options map: {@code up} is always requested; {@code uv} is set only when the request pins
     * it (as {@code libfido2}'s {@code fido_opt_t} mapping does).
     */
    private static void writeOptions(CborSink sink, UserVerification userVerification) {
        switch (userVerification) {
            case REQUIRED -> sink.writeMapHeader(2)
                    .writeText(OPTION_USER_PRESENCE).writeBool(true)
                    .writeText(OPTION_USER_VERIFICATION).writeBool(true);
            case DISCOURAGED -> sink.writeMapHeader(2)
                    .writeText(OPTION_USER_PRESENCE).writeBool(true)
                    .writeText(OPTION_USER_VERIFICATION).writeBool(false);
            case PREFERRED -> sink.writeMapHeader(1)
                    .writeText(OPTION_USER_PRESENCE).writeBool(true);
        }
    }
}
