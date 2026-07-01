package com.github.auties00.warden;

import java.time.Duration;
import java.util.Base64;
import java.util.Objects;

/**
 * The challenge handed to a {@link WardenAuthenticator} to assert against.
 *
 * <p>Carries everything a WebAuthn {@code navigator.credentials.get} ceremony needs: the relying party, the
 * server challenge, the optional allow list of acceptable credential ids (empty for a discoverable-credential
 * request), the user-verification preference, the ceremony timeout, the optional PRF evaluation input, and the
 * {@code origin} the assertion's {@code clientDataJSON} must declare.
 *
 * <p>All binary components are copied on construction and on access, so a request is immutable and callers may
 * reuse the arrays they pass in.
 *
 * @param relyingPartyId       the relying-party identifier, for example {@code example.com}; must not be
 *                             {@code null} or blank
 * @param challenge            the raw server challenge bytes; must not be {@code null} or empty
 * @param allowedCredentialIds the acceptable credential ids, or an empty array for a discoverable
 *                             (allow-list-less) request; must not be {@code null}
 * @param userVerification     the user-verification preference; must not be {@code null}
 * @param timeout              the ceremony timeout; must not be {@code null} and must be positive
 * @param prfEvalFirst         the first PRF (hmac-secret) evaluation input, or {@code null} when no PRF is
 *                             requested
 * @param origin               the origin the assertion's {@code clientDataJSON} must declare, for example
 *                             {@code https://example.com}; must not be {@code null} or blank
 */
public record PasskeyRequest(String relyingPartyId, byte[] challenge, byte[][] allowedCredentialIds,
                             UserVerification userVerification, Duration timeout, byte[] prfEvalFirst,
                             String origin) {
    /**
     * The default ceremony timeout used by the {@code (relyingPartyId, challenge, origin)} constructor, two
     * minutes.
     */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofMinutes(2);

    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    /**
     * Validates the components, then copies the binary ones so the request owns immutable state.
     *
     * @throws NullPointerException     if any required component is {@code null}, or any allow-list entry is
     *                                  {@code null}
     * @throws IllegalArgumentException if {@code relyingPartyId} or {@code origin} is blank, the
     *                                  {@code challenge} is empty, or the {@code timeout} is not positive
     */
    public PasskeyRequest {
        Objects.requireNonNull(relyingPartyId, "relyingPartyId must not be null");
        Objects.requireNonNull(challenge, "challenge must not be null");
        Objects.requireNonNull(allowedCredentialIds, "allowedCredentialIds must not be null");
        Objects.requireNonNull(userVerification, "userVerification must not be null");
        Objects.requireNonNull(timeout, "timeout must not be null");
        Objects.requireNonNull(origin, "origin must not be null");
        if (relyingPartyId.isBlank()) {
            throw new IllegalArgumentException("relyingPartyId must not be blank");
        }
        if (origin.isBlank()) {
            throw new IllegalArgumentException("origin must not be blank");
        }
        if (challenge.length == 0) {
            throw new IllegalArgumentException("challenge must not be empty");
        }
        if (timeout.isZero() || timeout.isNegative()) {
            throw new IllegalArgumentException("timeout must be positive, got " + timeout);
        }
        challenge = challenge.clone();
        allowedCredentialIds = deepCopy(allowedCredentialIds);
        prfEvalFirst = prfEvalFirst == null ? null : prfEvalFirst.clone();
    }

    /**
     * Builds a discoverable-credential request with no allow list, {@link UserVerification#PREFERRED},
     * {@link #DEFAULT_TIMEOUT}, and no PRF.
     *
     * @param relyingPartyId the relying-party identifier, for example {@code example.com}
     * @param challenge      the raw server challenge bytes
     * @param origin         the origin the assertion's {@code clientDataJSON} must declare
     * @throws NullPointerException     if any argument is {@code null}
     * @throws IllegalArgumentException if {@code relyingPartyId} or {@code origin} is blank or the
     *                                  {@code challenge} is empty
     */
    public PasskeyRequest(String relyingPartyId, byte[] challenge, String origin) {
        this(relyingPartyId, challenge, new byte[0][], UserVerification.PREFERRED, DEFAULT_TIMEOUT, null, origin);
    }

    /**
     * Returns a copy of the raw server challenge bytes.
     *
     * @return the challenge; never {@code null} or empty
     */
    @Override
    public byte[] challenge() {
        return challenge.clone();
    }

    /**
     * Returns a deep copy of the acceptable credential ids.
     *
     * @return the allow list, empty for a discoverable request; never {@code null}
     */
    @Override
    public byte[][] allowedCredentialIds() {
        return deepCopy(allowedCredentialIds);
    }

    /**
     * Returns a copy of the first PRF evaluation input, or {@code null} when none was requested.
     *
     * @return the PRF input, or {@code null}
     */
    @Override
    public byte[] prfEvalFirst() {
        return prfEvalFirst == null ? null : prfEvalFirst.clone();
    }

    /**
     * Serialises this request into the {@code {"publicKey": ...}} JSON a browser's
     * {@code navigator.credentials.get} accepts, with every binary field URL-safe base64 encoded.
     *
     * <p>This is the form to hand to a relay that forwards the ceremony to an authenticator it controls (a
     * browser, the user's phone, a hardware key) when the platform backend is not the right fit.
     *
     * @return the {@code navigator.credentials.get} options as a JSON string
     */
    public String toWebAuthnGetJson() { // Done manually so we don't need a JSON dependency
        var json = new StringBuilder(128)
                .append("{\"publicKey\":{\"challenge\":\"")
                .append(BASE64URL.encodeToString(challenge))
                .append("\",\"rpId\":\"");
        escapeInto(json, relyingPartyId);
        json.append("\",\"userVerification\":\"")
                .append(userVerification.wireValue())
                .append("\",\"timeout\":")
                .append(timeout.toMillis());
        if (allowedCredentialIds.length > 0) {
            json.append(",\"allowCredentials\":[");
            for (var i = 0; i < allowedCredentialIds.length; i++) {
                if (i > 0) {
                    json.append(',');
                }
                json.append("{\"type\":\"public-key\",\"id\":\"")
                        .append(BASE64URL.encodeToString(allowedCredentialIds[i]))
                        .append("\"}");
            }
            json.append(']');
        }
        if (prfEvalFirst != null) {
            json.append(",\"extensions\":{\"prf\":{\"eval\":{\"first\":\"")
                    .append(BASE64URL.encodeToString(prfEvalFirst))
                    .append("\"}}}");
        }
        return json.append("}}").toString();
    }

    /**
     * Returns a description that omits the challenge and PRF bytes.
     *
     * @return a diagnostic string carrying the relying party, origin, allow-list size, user verification, and
     *         timeout, but no secret material
     */
    @Override
    public String toString() {
        return "PasskeyRequest[relyingPartyId=" + relyingPartyId
                + ", challenge=" + challenge.length + " bytes"
                + ", allowedCredentialIds=" + allowedCredentialIds.length
                + ", userVerification=" + userVerification
                + ", timeout=" + timeout
                + ", prf=" + (prfEvalFirst != null)
                + ", origin=" + origin + "]";
    }

    /**
     * Deep-copies an array of credential ids, rejecting null entries.
     *
     * @param ids the ids to copy
     * @return an independent copy
     * @throws NullPointerException if any entry is {@code null}
     */
    private static byte[][] deepCopy(byte[][] ids) {
        var copy = new byte[ids.length][];
        for (var i = 0; i < ids.length; i++) {
            copy[i] = Objects.requireNonNull(ids[i], "allowedCredentialIds must not contain null").clone();
        }
        return copy;
    }

    /**
     * Appends {@code value} to {@code out}, escaping the characters JSON strings require to be escaped.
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
