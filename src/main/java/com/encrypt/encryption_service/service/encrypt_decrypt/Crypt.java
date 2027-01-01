package com.encrypt.encryption_service.service.encrypt_decrypt;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;

public interface Crypt {
    byte[] encrypt(byte[] file, PublicKey key) throws GeneralSecurityException;

    /**
     * @throws GeneralSecurityException if the data is malformed, was tampered with, or was
     *                                  encrypted for a different key
     */
    byte[] decrypt(byte[] file, PrivateKey key) throws GeneralSecurityException;
}
