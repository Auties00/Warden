package com.github.auties00.warden.hybrid.crypto;

import com.github.auties00.warden.util.Log;
import java.lang.System.Logger.Level;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The Noise symmetric state used by the FIDO hybrid transport, ported operation-for-operation from the caBLE v2
 * reference. It tracks the chaining key, the running transcript hash {@code h}, and the current cipher key, and
 * exposes the mixing and AEAD steps a handshake pattern drives ({@link HybridHandshake} runs the {@code KNpsk0}
 * initiator on top of it).
 *
 * <p>Two details match the reference exactly: the protocol name seeds both the chaining key and {@code h}
 * zero-padded to 32 bytes (it is never hashed), and the AEAD nonce places the message counter in its <em>first</em>
 * four bytes (unlike the post-handshake {@link HybridTunnelCrypter}, which uses the last four).
 */
public final class HybridNoise {
    private static final System.Logger LOG = Log.get(HybridNoise.class);
    private static final byte[] EMPTY = new byte[0];

    /** Writes the big-endian message counter into the AEAD nonce's first four bytes in a single store. */
    private static final VarHandle INT_BE = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.BIG_ENDIAN);

    private static final String SHA_256 = "SHA-256";

    private final MessageDigest sha256 = sha256();
    private byte[] chainingKey;
    private byte[] hash;
    private byte[] cipherKey;
    private int nonce;

    /**
     * Seeds the chaining key and transcript hash from the protocol name (zero-padded to 32 bytes).
     */
    public void initialize(String protocolName) {
        LOG.log(Level.TRACE, () -> "noise.initialize protocol=" + protocolName);
        var name = protocolName.getBytes(US_ASCII);
        chainingKey = new byte[32];
        System.arraycopy(name, 0, chainingKey, 0, name.length);
        hash = chainingKey.clone();
        cipherKey = null;
        nonce = 0;
    }

    /**
     * {@code h = SHA-256(h || data)}.
     */
    public void mixHash(byte[] data) {
        LOG.log(Level.TRACE, () -> "noise.mixHash dataLen=" + data.length);
        sha256.update(hash);
        sha256.update(data);
        hash = sha256.digest();
    }

    /**
     * Absorbs key material: {@code (chainingKey, cipherKey) = HKDF(chainingKey, ikm)}.
     */
    public void mixKey(byte[] ikm) {
        LOG.log(Level.TRACE, () -> "noise.mixKey ikmLen=" + ikm.length + " -> chainingKey+cipherKey (32+32)");
        var output = HybridCrypto.hkdf(chainingKey, ikm, EMPTY, 64);
        chainingKey = Arrays.copyOfRange(output, 0, 32);
        initializeKey(Arrays.copyOfRange(output, 32, 64));
    }

    /**
     * Absorbs the PSK: an {@code HKDF} with three outputs, new chaining key, a value mixed into {@code h}, and
     * the new cipher key.
     */
    public void mixKeyAndHash(byte[] ikm) {
        LOG.log(Level.TRACE, () -> "noise.mixKeyAndHash (PSK) ikmLen=" + ikm.length + " -> chainingKey+hash+cipherKey (32+32+32)");
        var output = HybridCrypto.hkdf(chainingKey, ikm, EMPTY, 96);
        chainingKey = Arrays.copyOfRange(output, 0, 32);
        mixHash(Arrays.copyOfRange(output, 32, 64));
        initializeKey(Arrays.copyOfRange(output, 64, 96));
    }

    /**
     * Seals {@code plaintext} with {@code h} as additional data, then mixes the ciphertext into {@code h}.
     */
    public byte[] encryptAndHash(byte[] plaintext) {
        var ciphertext = HybridCrypto.seal(cipherKey, noiseNonce(nonce++), plaintext, hash);
        mixHash(ciphertext);
        LOG.log(Level.TRACE, () -> "noise.encryptAndHash plaintextLen=" + plaintext.length + " -> ciphertextLen=" + ciphertext.length);
        return ciphertext;
    }

    /**
     * Opens {@code ciphertext} with {@code h} as additional data, then mixes the ciphertext into {@code h}.
     */
    public byte[] decryptAndHash(byte[] ciphertext) {
        var plaintext = HybridCrypto.open(cipherKey, noiseNonce(nonce++), ciphertext, hash);
        mixHash(ciphertext);
        LOG.log(Level.TRACE, () -> "noise.decryptAndHash ciphertextLen=" + ciphertext.length + " -> plaintextLen=" + plaintext.length);
        return plaintext;
    }

    /**
     * Derives the two post-handshake traffic keys from the final chaining key. The initiator sends with the
     * first and receives with the second; the responder mirrors.
     */
    public byte[][] trafficKeys() {
        LOG.log(Level.DEBUG, "noise.split -> 2 transport keys (32 bytes each)");
        var output = HybridCrypto.hkdf(chainingKey, EMPTY, EMPTY, 64);
        return new byte[][]{Arrays.copyOfRange(output, 0, 32), Arrays.copyOfRange(output, 32, 64)};
    }

    private void initializeKey(byte[] key) {
        cipherKey = key;
        nonce = 0;
    }

    private static byte[] noiseNonce(int counter) {
        var nonce = new byte[12];
        INT_BE.set(nonce, 0, counter);
        return nonce;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance(SHA_256);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
