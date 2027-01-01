package com.encrypt.encryption_service.service;

import com.encrypt.encryption_service.config.AppConfig;
import com.encrypt.encryption_service.db.UserEntity;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Date;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

/** Access and refresh tokens are signed with separate key pairs and are not interchangeable. */
@Service
@RequiredArgsConstructor
public class JwtService {

    private static final String HASH_ALGO = "SHA3-256";
    private static final String TTYPE = "ttype";
    private static final String ACCESS = "ACCESS";
    private static final String REFRESH = "REFRESH";

    private final AppConfig appConfig;

    public String generateAccessToken(UserEntity user) {
        return buildToken(user, ACCESS, appConfig.getAccessTokenExpiration(), appConfig.getAccessPrivateKey());
    }

    public String generateRefreshToken(UserEntity user) {
        return buildToken(user, REFRESH, appConfig.getRefreshTokenExpiration(), appConfig.getRefreshPrivateKey());
    }

    private String buildToken(UserEntity user, String type, long expiration, PrivateKey key) {
        Date now = new Date();
        return Jwts.builder()
                .claim(TTYPE, type)
                .claim("userId", user.getUserId())
                .claim("userEmail", user.getEmail())
                .setSubject(user.getUserId())
                // Without an id, two logins in the same second would produce identical tokens.
                .setId(UUID.randomUUID().toString())
                .setIssuedAt(now)
                .setExpiration(new Date(now.getTime() + expiration))
                .signWith(key, SignatureAlgorithm.RS256)
                .compact();
    }

    /** @return the user id, or empty if the signature, expiry or token type is wrong */
    public Optional<String> verifyAccessToken(String token) {
        return verify(token, ACCESS, appConfig.getAccessPublicKey());
    }

    /** @return the user id, or empty if the signature, expiry or token type is wrong */
    public Optional<String> verifyRefreshToken(String token) {
        return verify(token, REFRESH, appConfig.getRefreshPublicKey());
    }

    private Optional<String> verify(String token, String type, PublicKey key) {
        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(key)
                    .require(TTYPE, type)
                    .build()
                    .parseClaimsJws(token)
                    .getBody();
            return Optional.ofNullable(claims.getSubject());
        } catch (JwtException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** Only hashes are stored, so a database leak does not expose usable tokens. */
    public String getHashedTokenValue(String token) {
        try {
            byte[] hash = MessageDigest.getInstance(HASH_ALGO).digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
