package com.github.auties00.warden.hybrid.qr;
import com.github.auties00.warden.hybrid.crypto.HybridCrypto;
import com.github.auties00.warden.hybrid.tunnel.HybridTunnel;
import com.github.auties00.warden.util.Log;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.lang.System.Logger.Level;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Decrypts the 20-byte BLE advertisement the phone broadcasts after scanning the QR code, and resolves the
 * tunnel server it points at, the last caBLE v2 crypto step before the {@link HybridTunnel} WebSocket.
 *
 * <p>The advert is {@code AES-256-ECB(EIDKey[0:32], eid)} (a single 16-byte block) followed by the first four
 * bytes of {@code HMAC-SHA256(EIDKey[32:64], ciphertext)}. The decrypted 16-byte EID is
 * {@code [0]=reserved(0) | [1:11]=nonce | [11:14]=routing id | [14:16]=tunnel domain (big-endian)}. The EID key
 * itself is {@code derive(qrSecret, EID_KEY)} (no salt).
 */
public final class HybridAdvert {
    private static final System.Logger LOG = Log.get(HybridAdvert.class);

    /** Reads the little-endian 64-bit prefix of the derived-domain hash in a single load. */
    private static final VarHandle LONG_LE = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

    private static final HexFormat UPPER_HEX = HexFormat.of().withUpperCase();
    private static final String DERIVED_DOMAIN_PREFIX = "caBLEv2 tunnel server domain";
    private static final String BASE32 = "abcdefghijklmnopqrstuvwxyz234567";
    private static final String[] DERIVED_TLDS = {"com", "org", "net", "info"};
    private static final String[] ASSIGNED_DOMAINS = {"cable.ua5v.com", "cable.auth.com"};
    private static final String AES = "AES";
    private static final String AES_ECB = "AES/ECB/NoPadding";
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final String SHA_256 = "SHA-256";

    /**
     * The fields carried by a decrypted advert.
     *
     * @param tunnelDomain the encoded 16-bit tunnel-server domain (resolve with {@link #decodeDomain})
     * @param routingId    the 3-byte routing id
     * @param nonce        the 10-byte nonce
     * @param plaintextEid the full 16-byte decrypted EID, which is the salt for the PSK derivation
     */
    public record Decrypted(int tunnelDomain, byte[] routingId, byte[] nonce, byte[] plaintextEid) {
    }

    private HybridAdvert() {
        throw new AssertionError("No instances");
    }

    /**
     * Derives the EID key from the QR secret: {@code HKDF} with the {@code EID_KEY} selector and no salt.
     */
    public static byte[] eidKey(byte[] qrSecret) {
        var key = HybridCrypto.derive(qrSecret, null, HybridCrypto.DerivedValueType.EID_KEY, HybridCrypto.EID_KEY_SIZE);
        LOG.log(Level.TRACE, () -> "derived EID key (" + key.length + " bytes)");
        return key;
    }

    /**
     * Verifies and decrypts a 20-byte advert.
     *
     * @throws IllegalArgumentException if the length, tag, or reserved marker is wrong
     */
    public static Decrypted decrypt(byte[] eidKey, byte[] advert) {
        LOG.log(Level.TRACE, () -> "decrypting advert: " + UPPER_HEX.formatHex(advert));
        if (advert.length != HybridCrypto.ADVERT_SIZE) {
            throw new IllegalArgumentException("advert must be " + HybridCrypto.ADVERT_SIZE + " bytes");
        }
        var ciphertext = Arrays.copyOfRange(advert, 0, 16);
        var tag = Arrays.copyOfRange(advert, 16, HybridCrypto.ADVERT_SIZE);
        var expectedTag = Arrays.copyOf(hmacSha256(Arrays.copyOfRange(eidKey, 32, 64), ciphertext), 4);
        if (!MessageDigest.isEqual(tag, expectedTag)) {
            LOG.log(Level.TRACE, () -> "advert tag mismatch: expected=" + UPPER_HEX.formatHex(expectedTag)
                    + " actual=" + UPPER_HEX.formatHex(tag));
            throw new IllegalArgumentException("advert authentication failed");
        }
        LOG.log(Level.TRACE, "advert authentication tag verified");
        var eid = aes(Cipher.DECRYPT_MODE, Arrays.copyOfRange(eidKey, 0, 32), ciphertext);
        if (eid[0] != 0) {
            throw new IllegalArgumentException("advert reserved byte was not zero");
        }
        var nonce = Arrays.copyOfRange(eid, 1, 11);
        var routingId = Arrays.copyOfRange(eid, 11, 14);
        var tunnelDomain = ((eid[14] & 0xFF) << 8) | (eid[15] & 0xFF);
        LOG.log(Level.TRACE, () -> "advert decrypted: tunnelDomain=" + tunnelDomain
                + " routingId=" + UPPER_HEX.formatHex(routingId) + " nonce=" + UPPER_HEX.formatHex(nonce));
        return new Decrypted(tunnelDomain, routingId, nonce, eid);
    }

    /**
     * Encrypts an EID into a 20-byte advert (the inverse of {@link #decrypt}, used for parity testing).
     */
    public static byte[] encrypt(byte[] eidKey, int tunnelDomain, byte[] routingId, byte[] nonce) {
        LOG.log(Level.TRACE, () -> "encrypting advert: tunnelDomain=" + tunnelDomain
                + " routingId=" + UPPER_HEX.formatHex(routingId) + " nonce=" + UPPER_HEX.formatHex(nonce));
        var eid = new byte[16];
        System.arraycopy(nonce, 0, eid, 1, HybridCrypto.NONCE_SIZE);
        System.arraycopy(routingId, 0, eid, 11, HybridCrypto.ROUTING_ID_SIZE);
        eid[14] = (byte) (tunnelDomain >>> 8);
        eid[15] = (byte) tunnelDomain;
        var ciphertext = aes(Cipher.ENCRYPT_MODE, Arrays.copyOfRange(eidKey, 0, 32), eid);
        var tag = Arrays.copyOf(hmacSha256(Arrays.copyOfRange(eidKey, 32, 64), ciphertext), 4);
        var advert = Arrays.copyOf(ciphertext, HybridCrypto.ADVERT_SIZE);
        System.arraycopy(tag, 0, advert, 16, 4);
        LOG.log(Level.TRACE, () -> "encrypted advert: " + UPPER_HEX.formatHex(advert));
        return advert;
    }

    /**
     * Resolves an encoded tunnel-server domain to a hostname: indices {@code 0}/{@code 1} are the assigned
     * Google/Apple servers, and values {@code >= 256} are derived by hashing (values {@code 2..255} are
     * reserved).
     */
    public static String decodeDomain(int tunnelDomain) {
        if (tunnelDomain < ASSIGNED_DOMAINS.length) {
            return ASSIGNED_DOMAINS[tunnelDomain];
        }
        if (tunnelDomain < 256) {
            throw new IllegalArgumentException("reserved tunnel-server domain " + tunnelDomain);
        }
        var template = new byte[31];
        var prefix = DERIVED_DOMAIN_PREFIX.getBytes(US_ASCII);
        System.arraycopy(prefix, 0, template, 0, prefix.length);
        template[28] = (byte) tunnelDomain;
        template[29] = (byte) (tunnelDomain >>> 8);
        var digest = sha256(template);
        var result = (long) LONG_LE.get(digest, 0);
        var tld = DERIVED_TLDS[(int) (result & 3)];
        result >>>= 2;
        var host = new StringBuilder("cable.");
        while (result != 0) {
            host.append(BASE32.charAt((int) (result & 31)));
            result >>>= 5;
        }
        return host.append('.').append(tld).toString();
    }

    /**
     * Builds the {@code wss://…/cable/connect/<routing>/<tunnel>} URL the client connects to.
     */
    public static String connectUrl(int tunnelDomain, byte[] routingId, byte[] tunnelId) {
        var url = "wss://" + decodeDomain(tunnelDomain) + "/cable/connect/"
                + UPPER_HEX.formatHex(routingId) + "/" + UPPER_HEX.formatHex(tunnelId);
        LOG.log(Level.TRACE, () -> "resolved connect URL: " + url);
        return url;
    }

    private static byte[] aes(int mode, byte[] key, byte[] block) {
        try {
            var cipher = Cipher.getInstance(AES_ECB);
            cipher.init(mode, new SecretKeySpec(key, AES));
            return cipher.doFinal(block);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("AES-256-ECB failed", exception);
        }
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            var mac = Mac.getInstance(HMAC_SHA256);
            mac.init(new SecretKeySpec(key, HMAC_SHA256));
            return mac.doFinal(data);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable", exception);
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance(SHA_256).digest(data);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
