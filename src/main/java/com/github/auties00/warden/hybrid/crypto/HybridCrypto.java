package com.github.auties00.warden.hybrid.crypto;

import com.github.auties00.warden.util.Log;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.lang.System.Logger.Level;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.math.BigInteger;
import java.nio.ByteOrder;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

/**
 * The dependency-free cryptographic primitives the FIDO hybrid (caBLE v2) transport is built on, all backed by
 * the JDK: P-256 key agreement, {@code HKDF-SHA256}, and {@code AES-256-GCM}.
 *
 * <p>The key schedule matches the caBLE v2 reference: {@link #derive} is
 * {@code HKDF-SHA256(ikm = secret, salt = nonce, info = uint32_le(type))}, where {@code type} is a
 * {@link DerivedValueType}. The QR flow uses a {@code Noise_KNpsk0_P256_AES256GCM_SHA256} handshake (implemented
 * on top of these primitives in a later stage).
 */
public final class HybridCrypto {
    private static final System.Logger LOG = Log.get(HybridCrypto.class);

    /** Writes the little-endian {@code uint32} {@code info} selector for {@link #derive} in a single store. */
    private static final VarHandle INT_LE = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);

    /** Byte lengths fixed by the caBLE v2 constants. */
    public static final int QR_SECRET_SIZE = 16;
    public static final int NONCE_SIZE = 10;
    public static final int EID_KEY_SIZE = 64;
    public static final int PSK_SIZE = 32;
    public static final int TUNNEL_ID_SIZE = 16;
    public static final int ROUTING_ID_SIZE = 3;
    public static final int ADVERT_SIZE = 20;
    public static final int COMPRESSED_PUBLIC_KEY_SIZE = 33;
    public static final int UNCOMPRESSED_PUBLIC_KEY_SIZE = 65;

    private static final String EC = "EC";
    private static final String CURVE = "secp256r1";
    private static final String ECDH = "ECDH";
    private static final String AES = "AES";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final String HKDF = "HKDF-SHA256";
    private static final int GCM_TAG_BITS = 128;

    /**
     * The {@code info} selector mixed into {@link #derive}; the ordinal is the on-wire value.
     */
    public enum DerivedValueType {
        EID_KEY(1),
        TUNNEL_ID(2),
        PSK(3);

        private final int value;

        DerivedValueType(int value) {
            this.value = value;
        }
    }

    private HybridCrypto() {
        throw new AssertionError("No instances");
    }

    /**
     * Generates a fresh P-256 identity key pair; its public point goes in the QR code and its private key is the
     * Noise static key.
     */
    public static KeyPair generateIdentityKey() {
        try {
            var generator = KeyPairGenerator.getInstance(EC);
            generator.initialize(new ECGenParameterSpec(CURVE));
            var keyPair = generator.generateKeyPair();
            LOG.log(Level.TRACE, "generateIdentityKey -> new P-256 key pair");
            return keyPair;
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("P-256 is unavailable", exception);
        }
    }

    /**
     * Encodes a P-256 public key in SEC1 compressed form ({@code 0x02}/{@code 0x03} prefix plus the 32-byte X).
     */
    public static byte[] compress(ECPublicKey key) {
        var point = key.getW();
        var out = new byte[COMPRESSED_PUBLIC_KEY_SIZE];
        out[0] = (byte) (point.getAffineY().testBit(0) ? 0x03 : 0x02);
        var x = fixedLength(point.getAffineX(), 32);
        System.arraycopy(x, 0, out, 1, 32);
        LOG.log(Level.TRACE, () -> "compress -> " + out.length + "-byte SEC1 compressed point");
        return out;
    }

    /**
     * Encodes a P-256 public key in SEC1 uncompressed form ({@code 0x04} prefix plus the 32-byte X and Y); this
     * is the form mixed into the Noise transcript.
     */
    public static byte[] uncompressed(ECPublicKey key) {
        var point = key.getW();
        var out = new byte[UNCOMPRESSED_PUBLIC_KEY_SIZE];
        out[0] = 0x04;
        System.arraycopy(fixedLength(point.getAffineX(), 32), 0, out, 1, 32);
        System.arraycopy(fixedLength(point.getAffineY(), 32), 0, out, 33, 32);
        LOG.log(Level.TRACE, () -> "uncompressed -> " + out.length + "-byte SEC1 uncompressed point");
        return out;
    }

    /**
     * The caBLE {@code Derive}: {@code HKDF-SHA256(ikm = secret, salt = nonce, info = uint32_le(type))}. A
     * {@code null} or empty {@code nonce} means no salt.
     */
    public static byte[] derive(byte[] secret, byte[] nonce, DerivedValueType type, int length) {
        var info = new byte[4];
        INT_LE.set(info, 0, type.value);
        LOG.log(Level.TRACE, () -> "derive type=" + type + " saltLen=" + (nonce == null ? 0 : nonce.length)
                + " infoLen=" + info.length + " -> " + length + " bytes");
        return hkdf(nonce, secret, info, length);
    }

    /**
     * {@code HKDF-SHA256} (RFC 5869) via the JDK's built-in {@link KDF}: extract with {@code salt} then expand
     * with {@code info} to {@code length} bytes. A {@code null} or empty {@code salt} is omitted, so the
     * built-in supplies the RFC's {@code HashLen}-zero salt itself.
     */
    public static byte[] hkdf(byte[] salt, byte[] ikm, byte[] info, int length) {
        LOG.log(Level.TRACE, () -> "hkdf saltLen=" + (salt == null ? 0 : salt.length) + " ikmLen=" + ikm.length
                + " infoLen=" + info.length + " -> " + length + " bytes");
        try {
            var kdf = KDF.getInstance(HKDF);
            var params = HKDFParameterSpec.ofExtract().addIKM(ikm);
            if (salt != null && salt.length != 0) {
                params = params.addSalt(salt);
            }
            return kdf.deriveData(params.thenExpand(info, length));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HKDF-SHA256 is unavailable", exception);
        }
    }

    /**
     * Decodes a SEC1 uncompressed P-256 point ({@code 0x04} prefix plus 32-byte X and Y) into a public key, so
     * it can be fed to {@link #ecdh}.
     */
    public static ECPublicKey decodePublicKey(byte[] uncompressed) {
        LOG.log(Level.TRACE, () -> "decodePublicKey inLen=" + uncompressed.length);
        if (uncompressed.length != UNCOMPRESSED_PUBLIC_KEY_SIZE || uncompressed[0] != 0x04) {
            LOG.log(Level.WARNING, () -> "decodePublicKey: not an uncompressed P-256 point (inLen=" + uncompressed.length + ")");
            throw new IllegalArgumentException("expected an uncompressed P-256 point");
        }
        var x = new BigInteger(1, Arrays.copyOfRange(uncompressed, 1, 33));
        var y = new BigInteger(1, Arrays.copyOfRange(uncompressed, 33, 65));
        try {
            var spec = new ECPublicKeySpec(new ECPoint(x, y), ecParameters());
            return (ECPublicKey) KeyFactory.getInstance(EC).generatePublic(spec);
        } catch (GeneralSecurityException exception) {
            LOG.log(Level.WARNING, "decodePublicKey: invalid P-256 point", exception);
            throw new IllegalArgumentException("invalid P-256 point", exception);
        }
    }

    private static ECParameterSpec ecParameters() {
        try {
            var parameters = AlgorithmParameters.getInstance(EC);
            parameters.init(new ECGenParameterSpec(CURVE));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("P-256 parameters are unavailable", exception);
        }
    }

    /**
     * ECDH over P-256, returning the 32-byte X coordinate of the shared point (the Noise {@code DH} output).
     */
    public static byte[] ecdh(PrivateKey privateKey, ECPublicKey peer) {
        try {
            var agreement = KeyAgreement.getInstance(ECDH);
            agreement.init(privateKey);
            agreement.doPhase(peer, true);
            var shared = agreement.generateSecret();
            LOG.log(Level.TRACE, () -> "ecdh -> " + shared.length + "-byte shared secret");
            return shared;
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("ECDH is unavailable", exception);
        }
    }

    /**
     * {@code AES-256-GCM} seal with a 12-byte nonce and optional additional data.
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] additionalData) {
        return gcm(Cipher.ENCRYPT_MODE, key, nonce, plaintext, additionalData);
    }

    /**
     * {@code AES-256-GCM} open with a 12-byte nonce and optional additional data.
     */
    public static byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] additionalData) {
        return gcm(Cipher.DECRYPT_MODE, key, nonce, ciphertext, additionalData);
    }

    private static byte[] gcm(int mode, byte[] key, byte[] nonce, byte[] input, byte[] additionalData) {
        try {
            var cipher = Cipher.getInstance(AES_GCM);
            cipher.init(mode, new SecretKeySpec(key, AES), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            if (additionalData != null) {
                cipher.updateAAD(additionalData);
            }
            var output = cipher.doFinal(input);
            LOG.log(Level.TRACE, () -> (mode == Cipher.ENCRYPT_MODE ? "AES-GCM seal" : "AES-GCM open")
                    + " inLen=" + input.length + " nonceLen=" + nonce.length
                    + " aadLen=" + (additionalData == null ? 0 : additionalData.length)
                    + " -> " + output.length + " bytes");
            return output;
        } catch (GeneralSecurityException exception) {
            LOG.log(Level.ERROR, mode == Cipher.ENCRYPT_MODE ? "AES-GCM seal failed" : "AES-GCM open failed (bad tag?)", exception);
            throw new IllegalStateException("AES-256-GCM failed", exception);
        }
    }

    /**
     * Left-pads (or trims the sign byte from) a non-negative {@link BigInteger} to exactly {@code length} bytes.
     */
    static byte[] fixedLength(BigInteger value, int length) {
        var bytes = value.toByteArray();
        if (bytes.length == length) {
            return bytes;
        }
        var out = new byte[length];
        if (bytes.length > length) {
            System.arraycopy(bytes, bytes.length - length, out, 0, length);
        } else {
            System.arraycopy(bytes, 0, out, length - bytes.length, bytes.length);
        }
        return out;
    }
}
