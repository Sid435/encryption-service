package com.encrypt.encryption_service.config;

import lombok.Getter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Loads all key material once, at startup, so a missing or malformed key stops the
 * application from starting instead of failing on the first request.
 */
@Getter
@Configuration
public class AppConfig {

    private final PrivateKey accessPrivateKey;
    private final PublicKey accessPublicKey;
    private final long accessTokenExpiration;
    private final PrivateKey refreshPrivateKey;
    private final PublicKey refreshPublicKey;
    private final long refreshTokenExpiration;
    private final SecretKey aesKey;
    private final String emailSender;

    public AppConfig(
            @Value("${application.security.jwt.access-token.private-key}") String accessPrivateKeyPath,
            @Value("${application.security.jwt.access-token.public-key}") String accessPublicKeyPath,
            @Value("${application.security.jwt.access-token.expiration}") long accessTokenExpiration,
            @Value("${application.security.jwt.refresh-token.private-key}") String refreshPrivateKeyPath,
            @Value("${application.security.jwt.refresh-token.public-key}") String refreshPublicKeyPath,
            @Value("${application.security.jwt.refresh-token.expiration}") long refreshTokenExpiration,
            @Value("${encryption.aes.key}") String aesKeyPath,
            @Value("${spring.mail.username}") String emailSender) {
        this.accessPrivateKey = readPrivateKey(accessPrivateKeyPath);
        this.accessPublicKey = readPublicKey(accessPublicKeyPath);
        this.accessTokenExpiration = accessTokenExpiration;
        this.refreshPrivateKey = readPrivateKey(refreshPrivateKeyPath);
        this.refreshPublicKey = readPublicKey(refreshPublicKeyPath);
        this.refreshTokenExpiration = refreshTokenExpiration;
        this.aesKey = readAesKey(aesKeyPath);
        this.emailSender = emailSender;
    }

    private static SecretKey readAesKey(String path) {
        byte[] keyBytes = Base64.getDecoder().decode(read(path).trim());
        if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
            throw new IllegalStateException("Invalid AES key length: " + keyBytes.length + " bytes");
        }
        return new SecretKeySpec(keyBytes, "AES");
    }

    private static PrivateKey readPrivateKey(String path) {
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(readPem(path)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Not a PKCS#8 RSA private key: " + path, e);
        }
    }

    private static PublicKey readPublicKey(String path) {
        try {
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(readPem(path)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Not an X.509 RSA public key: " + path, e);
        }
    }

    private static byte[] readPem(String path) {
        String base64 = read(path)
                .replaceAll("-----(BEGIN|END) (PRIVATE|PUBLIC) KEY-----", "")
                .replaceAll("\\s+", "");
        return Base64.getDecoder().decode(base64);
    }

    private static String read(String path) {
        // Resolves classpath: and file: locations; a bare path is treated as classpath.
        try (InputStream is = new DefaultResourceLoader().getResource(path).getInputStream()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read key file: " + path, e);
        }
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
