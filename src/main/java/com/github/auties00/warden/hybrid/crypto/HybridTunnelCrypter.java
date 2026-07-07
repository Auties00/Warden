package com.github.auties00.warden.hybrid.crypto;

import com.github.auties00.warden.util.Log;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.lang.System.Logger.Level;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Encrypts the CTAP messages carried over the hybrid tunnel once the {@link HybridHandshake} completes, matching
 * the caBLE v2 {@code Crypter}: {@code AES-256-GCM} with a separate key and monotonic counter per direction, no
 * additional data, and length-hiding padding to a 32-byte boundary.
 *
 * <p>Each direction's 12-byte nonce is eight zero bytes followed by the big-endian counter (distinct from the
 * handshake nonce, which is counter-first). A message is padded to a multiple of 32 bytes by appending zero
 * bytes and a final byte holding the number of zeros added.
 *
 * <p>The key of each direction is fixed for the whole session, so one {@link Cipher} and {@link SecretKeySpec}
 * are built per direction and only re-initialised with a fresh nonce per message; the monotonic counters
 * guarantee the {@code (key, nonce)} pair never repeats. A crypter is driven single-threaded by one tunnel.
 */
public final class HybridTunnelCrypter {
    private static final System.Logger LOG = Log.get(HybridTunnelCrypter.class);
    private static final int PADDING_GRANULARITY = 32;

    /** Writes the big-endian message counter into the AEAD nonce's last four bytes in a single store. */
    private static final VarHandle INT_BE = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.BIG_ENDIAN);

    private static final String AES = "AES";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;

    private final Cipher writeCipher;
    private final Cipher readCipher;
    private final SecretKeySpec writeKey;
    private final SecretKeySpec readKey;
    private int writeSequence;
    private int readSequence;

    public HybridTunnelCrypter(byte[] writeKey, byte[] readKey) {
        this.writeKey = new SecretKeySpec(writeKey, AES);
        this.readKey = new SecretKeySpec(readKey, AES);
        try {
            this.writeCipher = Cipher.getInstance(AES_GCM);
            this.readCipher = Cipher.getInstance(AES_GCM);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("AES-256-GCM is unavailable", exception);
        }
    }

    /**
     * Pads and seals {@code message} for sending.
     */
    public byte[] encrypt(byte[] message) {
        var sequence = writeSequence++;
        byte[] ciphertext;
        try {
            writeCipher.init(Cipher.ENCRYPT_MODE, writeKey, new GCMParameterSpec(GCM_TAG_BITS, nonce(sequence)));
            ciphertext = writeCipher.doFinal(pad(message));
        } catch (GeneralSecurityException exception) {
            LOG.log(Level.ERROR, "tunnel encrypt failed", exception);
            throw new IllegalStateException("AES-256-GCM seal failed", exception);
        }
        LOG.log(Level.TRACE, () -> "tunnel encrypt seq=" + sequence + " plaintextLen=" + message.length
                + " -> ciphertextLen=" + ciphertext.length);
        return ciphertext;
    }

    /**
     * Opens and unpads a received {@code ciphertext}.
     */
    public byte[] decrypt(byte[] ciphertext) {
        var sequence = readSequence++;
        byte[] plaintext;
        try {
            readCipher.init(Cipher.DECRYPT_MODE, readKey, new GCMParameterSpec(GCM_TAG_BITS, nonce(sequence)));
            plaintext = unpad(readCipher.doFinal(ciphertext));
        } catch (GeneralSecurityException exception) {
            LOG.log(Level.ERROR, "tunnel decrypt failed (bad tag?)", exception);
            throw new IllegalStateException("AES-256-GCM open failed", exception);
        }
        LOG.log(Level.TRACE, () -> "tunnel decrypt seq=" + sequence + " ciphertextLen=" + ciphertext.length
                + " -> plaintextLen=" + plaintext.length);
        return plaintext;
    }

    private static byte[] pad(byte[] message) {
        var paddedSize = ((message.length + 1 + PADDING_GRANULARITY - 1) / PADDING_GRANULARITY) * PADDING_GRANULARITY;
        var padded = new byte[paddedSize];
        System.arraycopy(message, 0, padded, 0, message.length);
        padded[paddedSize - 1] = (byte) (paddedSize - message.length - 1);
        return padded;
    }

    private static byte[] unpad(byte[] padded) {
        var paddingLength = padded[padded.length - 1] & 0xFF;
        return Arrays.copyOf(padded, padded.length - paddingLength - 1);
    }

    private static byte[] nonce(int counter) {
        var nonce = new byte[12];
        INT_BE.set(nonce, 8, counter);
        return nonce;
    }
}
