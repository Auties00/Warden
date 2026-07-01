package com.github.auties00.warden;

import java.util.Objects;

/**
 * The assertion a {@link WardenAuthenticator} produced.
 *
 * <p>Mirrors a WebAuthn {@code PublicKeyCredential} assertion result: the credential id, the signed {@code
 * authenticatorData} and {@code clientDataJSON}, the signature over their concatenation, the optional user
 * handle for a discoverable credential, and the optional PRF (hmac-secret) output.
 *
 * <p>All binary components are copied on construction and on access, so an assertion is immutable.
 *
 * @param credentialId      the id of the credential that signed; must not be {@code null}
 * @param authenticatorData the raw authenticator data; must not be {@code null}
 * @param clientDataJson    the raw {@code clientDataJSON} that was signed; must not be {@code null}
 * @param signature         the signature over {@code authenticatorData || SHA-256(clientDataJSON)}; must not
 *                          be {@code null}
 * @param userHandle        the user handle, or {@code null} when none was returned
 * @param prfOutput         the first PRF evaluation result, or {@code null} when PRF was not evaluated
 */
public record PasskeyAssertion(byte[] credentialId, byte[] authenticatorData, byte[] clientDataJson,
                               byte[] signature, byte[] userHandle, byte[] prfOutput) {
    /**
     * Validates the required components, then copies the binary ones so the assertion owns immutable state.
     *
     * @throws NullPointerException if {@code credentialId}, {@code authenticatorData}, {@code clientDataJson}
     *                              or {@code signature} is {@code null}
     */
    public PasskeyAssertion {
        Objects.requireNonNull(credentialId, "credentialId must not be null");
        Objects.requireNonNull(authenticatorData, "authenticatorData must not be null");
        Objects.requireNonNull(clientDataJson, "clientDataJson must not be null");
        Objects.requireNonNull(signature, "signature must not be null");
        credentialId = credentialId.clone();
        authenticatorData = authenticatorData.clone();
        clientDataJson = clientDataJson.clone();
        signature = signature.clone();
        userHandle = userHandle == null ? null : userHandle.clone();
        prfOutput = prfOutput == null ? null : prfOutput.clone();
    }

    /**
     * Returns a copy of the credential id that signed.
     *
     * @return the credential id; never {@code null}
     */
    @Override
    public byte[] credentialId() {
        return credentialId.clone();
    }

    /**
     * Returns a copy of the raw authenticator data.
     *
     * @return the authenticator data; never {@code null}
     */
    @Override
    public byte[] authenticatorData() {
        return authenticatorData.clone();
    }

    /**
     * Returns a copy of the {@code clientDataJSON} that was signed.
     *
     * @return the {@code clientDataJSON}; never {@code null}
     */
    @Override
    public byte[] clientDataJson() {
        return clientDataJson.clone();
    }

    /**
     * Returns a copy of the signature over {@code authenticatorData || SHA-256(clientDataJSON)}.
     *
     * @return the signature; never {@code null}
     */
    @Override
    public byte[] signature() {
        return signature.clone();
    }

    /**
     * Returns a copy of the user handle, or {@code null} when none was returned.
     *
     * @return the user handle, or {@code null}
     */
    @Override
    public byte[] userHandle() {
        return userHandle == null ? null : userHandle.clone();
    }

    /**
     * Returns a copy of the first PRF evaluation result, or {@code null} when PRF was not evaluated.
     *
     * @return the PRF output, or {@code null}
     */
    @Override
    public byte[] prfOutput() {
        return prfOutput == null ? null : prfOutput.clone();
    }

    /**
     * Returns a description carrying the component sizes but no secret material.
     *
     * @return a diagnostic string
     */
    @Override
    public String toString() {
        return "PasskeyAssertion[credentialId=" + credentialId.length + " bytes"
                + ", authenticatorData=" + authenticatorData.length + " bytes"
                + ", clientDataJson=" + clientDataJson.length + " bytes"
                + ", signature=" + signature.length + " bytes"
                + ", userHandle=" + (userHandle == null ? "none" : userHandle.length + " bytes")
                + ", prfOutput=" + (prfOutput == null ? "none" : prfOutput.length + " bytes") + "]";
    }
}
