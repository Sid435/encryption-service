package com.encrypt.encryption_service.service;

import com.encrypt.encryption_service.db.UserDeviceDetailsEntity;
import com.encrypt.encryption_service.db.UserEntity;
import com.encrypt.encryption_service.dto.response.AuthenticationResponse;
import com.encrypt.encryption_service.exception.ApiException;
import com.encrypt.encryption_service.repository.UserDeviceDetailsRepository;
import com.encrypt.encryption_service.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

/** Issues, verifies, rotates and revokes sessions. One device row is one session. */
@RequiredArgsConstructor
@Service
public class AuthService {

    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final UserDeviceDetailsRepository userDeviceDetailsRepository;

    @Transactional
    public AuthenticationResponse startSession(UserEntity user) {
        UserDeviceDetailsEntity session = UserDeviceDetailsEntity.builder()
                .deviceToken(UUID.randomUUID().toString())
                .user(user)
                .build();
        return issueTokens(session, user);
    }

    /** Replaces both tokens, so each refresh token works only once. */
    @Transactional
    public AuthenticationResponse refresh(String refreshToken) {
        return jwtService.verifyRefreshToken(refreshToken)
                .flatMap(userId -> userDeviceDetailsRepository.findByUserIdAndRefreshToken(
                        userId, jwtService.getHashedTokenValue(refreshToken)))
                .map(session -> issueTokens(session, session.getUser()))
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "Invalid refresh token"));
    }

    /** Ends the session, which invalidates its access token and its refresh token. */
    @Transactional
    public void logout(String userId, String accessToken) {
        findSession(userId, accessToken).ifPresent(userDeviceDetailsRepository::delete);
    }

    /** @return the token's user, if the token is genuine, unexpired and not revoked */
    @Transactional(readOnly = true)
    public Optional<UserEntity> authenticateAccessToken(String accessToken) {
        return jwtService.verifyAccessToken(accessToken)
                .filter(userId -> findSession(userId, accessToken).isPresent())
                .map(userRepository::getUserByUserId);
    }

    private Optional<UserDeviceDetailsEntity> findSession(String userId, String accessToken) {
        return userDeviceDetailsRepository.findByUserIdAndAccessToken(
                userId, jwtService.getHashedTokenValue(accessToken));
    }

    private AuthenticationResponse issueTokens(UserDeviceDetailsEntity session, UserEntity user) {
        String accessToken = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);
        session.setUserAccessToken(jwtService.getHashedTokenValue(accessToken));
        session.setUserRefreshToken(jwtService.getHashedTokenValue(refreshToken));
        session.setLastLoginTime(LocalDateTime.now());
        userDeviceDetailsRepository.save(session);
        return AuthenticationResponse.builder().accessToken(accessToken).refreshToken(refreshToken).build();
    }
}
