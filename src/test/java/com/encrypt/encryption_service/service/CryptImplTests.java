package com.encrypt.encryption_service.service;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CryptImplTests {

    private static KeyPair alice;
    private static KeyPair bob;
    private final CryptImpl crypt = new CryptImpl();

    @BeforeAll
    static void generateKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        alice = generator.generateKeyPair();
        bob = generator.generateKeyPair();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 16, 1_000_003})
    void roundTrips(int size) throws Exception {
        byte[] plain = new byte[size];
        new SecureRandom().nextBytes(plain);
        assertArrayEquals(plain, crypt.decrypt(crypt.encrypt(plain, alice.getPublic()), alice.getPrivate()));
    }

    @Test
    void doesNotLeakRepeatedBlocks() throws Exception {
        byte[] encrypted = crypt.encrypt(new byte[64], alice.getPublic());
        int start = 4 + 4 + 256 + 12;
        assertFalse(Arrays.equals(Arrays.copyOfRange(encrypted, start, start + 16),
                Arrays.copyOfRange(encrypted, start + 16, start + 32)));
    }

    @Test
    void rejectsWrongKey() throws Exception {
        byte[] encrypted = crypt.encrypt("secret".getBytes(), alice.getPublic());
        assertThrows(GeneralSecurityException.class, () -> crypt.decrypt(encrypted, bob.getPrivate()));
    }

    @Test
    void rejectsAnyModifiedSection() throws Exception {
        byte[] encrypted = crypt.encrypt("secret".getBytes(), alice.getPublic());
        // magic, length, wrapped key, IV, ciphertext, tag
        for (int index : new int[]{0, 7, 100, 266, 277, encrypted.length - 1}) {
            byte[] tampered = encrypted.clone();
            tampered[index] ^= 1;
            assertThrows(GeneralSecurityException.class,
                    () -> crypt.decrypt(tampered, alice.getPrivate()), "byte " + index);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "", "00", "454e4332", "454e433200000100",
            "7fffffff41414141",         // claims a 2 GB key: used to exhaust the heap
            "ffffffff41414141",         // negative length
            "454e43327fffffff41414141"})
    void rejectsMalformedInput(String hex) {
        assertThrows(GeneralSecurityException.class,
                () -> crypt.decrypt(HexFormat.of().parseHex(hex), alice.getPrivate()));
    }

    @Test
    void stillReadsLegacyFormat() throws Exception {
        byte[] aesKey = new byte[32];
        new SecureRandom().nextBytes(aesKey);
        Cipher aes = Cipher.getInstance("AES");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"));
        byte[] cipherText = aes.doFinal("old file".getBytes());
        Cipher rsa = Cipher.getInstance("RSA");
        rsa.init(Cipher.ENCRYPT_MODE, alice.getPublic());
        byte[] wrapped = rsa.doFinal(aesKey);
        byte[] legacy = ByteBuffer.allocate(4 + wrapped.length + cipherText.length)
                .putInt(wrapped.length).put(wrapped).put(cipherText).array();

        assertArrayEquals("old file".getBytes(), crypt.decrypt(legacy, alice.getPrivate()));
    }
}
