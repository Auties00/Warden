package com.github.auties00.warden;

/**
 * The user-verification preference a {@link PasskeyRequest} expresses to the authenticator.
 *
 * <p>Mirrors the WebAuthn {@code UserVerificationRequirement} enumeration: whether the authenticator must,
 * may, or should not perform local user verification (a PIN or biometric) during the ceremony.
 */
public enum UserVerification {
    /**
     * User verification is required; the authenticator must verify the user or fail.
     */
    REQUIRED("required"),
    /**
     * User verification is preferred but not mandatory.
     */
    PREFERRED("preferred"),
    /**
     * User verification should not be performed, to streamline the ceremony.
     */
    DISCOURAGED("discouraged");

    /**
     * The lowercase token WebAuthn uses for this preference on the wire.
     */
    private final String wireValue;

    /**
     * Constructs a preference bound to its WebAuthn wire token.
     *
     * @param wireValue the lowercase WebAuthn token
     */
    UserVerification(String wireValue) {
        this.wireValue = wireValue;
    }

    /**
     * Returns the lowercase WebAuthn token for this preference.
     *
     * @return the wire token, for example {@code "preferred"}
     */
    public String wireValue() {
        return wireValue;
    }
}
