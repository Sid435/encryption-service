package com.encrypt.encryption_service.service;

import com.encrypt.encryption_service.service.encrypt_decrypt.Crypt;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;

/**
 * Hybrid encryption: a fresh AES-256 key encrypts the file with GCM, and the recipient's RSA
 * key wraps that AES key with OAEP.
 *
 * <pre>
 * magic "ENC2" (4) | wrapped key length (4) | wrapped key | IV (12) | ciphertext + GCM tag (16)
 * </pre>
 *
 * Everything before the IV is authenticated as GCM associated data.
 */
@Component
public class CryptImpl implements Crypt {

    private static final byte[] MAGIC = {'E', 'N', 'C', '2'};
    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH_BITS = 128;
    private static final int MAX_WRAPPED_KEY_LENGTH = 1024; // RSA-8192

    private static final String RSA_OAEP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    // Explicit, because the JDK otherwise uses SHA-1 for MGF1 under this transformation name.
    private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public byte[] encrypt(byte[] file, PublicKey publicKey) throws GeneralSecurityException {
        SecretKey aesKey = generateAesKey();

        Cipher rsaCipher = Cipher.getInstance(RSA_OAEP);
        rsaCipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_SHA256);
        byte[] wrappedKey = rsaCipher.doFinal(aesKey.getEncoded());

        byte[] header = ByteBuffer.allocate(MAGIC.length + Integer.BYTES + wrappedKey.length)
                .put(MAGIC).putInt(wrappedKey.length).put(wrappedKey).array();
        byte[] iv = new byte[IV_LENGTH];
        secureRandom.nextBytes(iv);

        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        aesCipher.updateAAD(header);
        byte[] cipherText = aesCipher.doFinal(file);

        return ByteBuffer.allocate(header.length + iv.length + cipherText.length)
                .put(header).put(iv).put(cipherText).array();
    }

    @Override
    public byte[] decrypt(byte[] encryptedData, PrivateKey privateKey) throws GeneralSecurityException {
        ByteBuffer buffer = ByteBuffer.wrap(encryptedData);
        if (!Arrays.equals(read(buffer, MAGIC.length), MAGIC)) {
            return decryptLegacy(encryptedData, privateKey);
        }
        byte[] wrappedKey = readWrappedKey(buffer);
        byte[] header = Arrays.copyOf(encryptedData, buffer.position());
        byte[] iv = read(buffer, IV_LENGTH);
        byte[] cipherText = read(buffer, buffer.remaining());

        Cipher rsaCipher = Cipher.getInstance(RSA_OAEP);
        rsaCipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP_SHA256);
        SecretKey aesKey = toAesKey(rsaCipher.doFinal(wrappedKey));

        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
        aesCipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        aesCipher.updateAAD(header);
        return aesCipher.doFinal(cipherText);
    }

    /**
     * Reads files produced before the "ENC2" format (AES-ECB, RSA PKCS#1 v1.5, no magic).
     * That format has no integrity protection, so it is only ever read, never written.
     */
    private byte[] decryptLegacy(byte[] encryptedData, PrivateKey privateKey) throws GeneralSecurityException {
        ByteBuffer buffer = ByteBuffer.wrap(encryptedData);
        byte[] wrappedKey = readWrappedKey(buffer);
        byte[] cipherText = read(buffer, buffer.remaining());

        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaCipher.init(Cipher.DECRYPT_MODE, privateKey);
        SecretKey aesKey = toAesKey(rsaCipher.doFinal(wrappedKey));

        Cipher aesCipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aesCipher.init(Cipher.DECRYPT_MODE, aesKey);
        return aesCipher.doFinal(cipherText);
    }

    private static byte[] readWrappedKey(ByteBuffer buffer) throws GeneralSecurityException {
        int length = ByteBuffer.wrap(read(buffer, Integer.BYTES)).getInt();
        if (length <= 0 || length > MAX_WRAPPED_KEY_LENGTH) {
            throw new GeneralSecurityException("Malformed encrypted file");
        }
        return read(buffer, length);
    }

    /** The length is checked before allocating: it can come from an untrusted upload. */
    private static byte[] read(ByteBuffer buffer, int length) throws GeneralSecurityException {
        if (length > buffer.remaining()) {
            throw new GeneralSecurityException("Malformed encrypted file");
        }
        byte[] bytes = new byte[length];
        buffer.get(bytes);
        return bytes;
    }

    private static SecretKey toAesKey(byte[] keyBytes) throws GeneralSecurityException {
        if (keyBytes.length != 32) {
            throw new GeneralSecurityException("Malformed encrypted file");
        }
        return new SecretKeySpec(keyBytes, "AES");
    }

    private static SecretKey generateAesKey() throws GeneralSecurityException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(256);
        return keyGenerator.generateKey();
    }
}
