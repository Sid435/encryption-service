package com.encrypt.encryption_service.service;

import com.encrypt.encryption_service.db.Keys;
import com.encrypt.encryption_service.db.Role;
import com.encrypt.encryption_service.db.UserEntity;
import com.encrypt.encryption_service.dto.request.UserLoginRequest;
import com.encrypt.encryption_service.dto.request.UserOnboardRequest;
import com.encrypt.encryption_service.dto.response.AuthenticationResponse;
import com.encrypt.encryption_service.dto.response.UserDetailsResponse;
import com.encrypt.encryption_service.dto.response.UserOffBoardResponse;
import com.encrypt.encryption_service.dto.response.UserOnboardResponse;
import com.encrypt.encryption_service.exception.ApiException;
import com.encrypt.encryption_service.repository.KeysRepository;
import com.encrypt.encryption_service.repository.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

@Service
public class UserService {

    private static final int BCRYPT_MAX_BYTES = 72;

    private final UserRepository userRepository;
    private final AuthService authService;
    private final PasswordEncoderService passwordEncoderService;
    private final KeysRepository keysRepository;
    private final String dummyPasswordHash;

    public UserService(UserRepository userRepository, AuthService authService,
                       PasswordEncoderService passwordEncoderService, KeysRepository keysRepository) {
        this.userRepository = userRepository;
        this.authService = authService;
        this.passwordEncoderService = passwordEncoderService;
        this.keysRepository = keysRepository;
        this.dummyPasswordHash = passwordEncoderService.encodePass(UUID.randomUUID().toString());
    }

    @Transactional
    public UserOnboardResponse signUp(UserOnboardRequest request) {
        String email = normalizeEmail(request.getEmail());
        if (request.getPassword().getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "password must be at most 72 bytes");
        }
        if (userRepository.getUserByEmail(email).isPresent()) {
            throw emailTaken();
        }

        KeyPair keyPair = generateUserRSAKey();
        UserEntity user = UserEntity.builder()
                .userId(UUID.randomUUID().toString())
                .email(email)
                .role(Role.USER)
                .publicKey(Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()))
                .password(passwordEncoderService.encodePass(request.getPassword()))
                .build();
        try {
            userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) { // lost a race with another signup
            throw emailTaken();
        }
        keysRepository.save(Keys.builder()
                .user(user)
                .privateKey(Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded()))
                .build());

        return toResponse(user, authService.startSession(user));
    }

    public UserOnboardResponse login(UserLoginRequest request) {
        Optional<UserEntity> user = userRepository.getUserByEmail(normalizeEmail(request.getEmail()));
        // Always check a hash, so response time does not reveal whether the email is registered.
        String hash = user.map(UserEntity::getPassword).orElse(dummyPasswordHash);
        boolean matches = passwordEncoderService.matchPass(request.getPassword(), hash);
        if (user.isEmpty() || !matches) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid email or password");
        }
        return toResponse(user.get(), authService.startSession(user.get()));
    }

    public boolean validateToken(String token) {
        return authService.authenticateAccessToken(token).isPresent();
    }

    /** Also deletes the user's sessions and private key: their files become unrecoverable. */
    @Transactional
    public UserOffBoardResponse signOff(String userId) {
        UserEntity user = userRepository.getUserByUserId(userId);
        if (user == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "User not found");
        }
        userRepository.delete(user);
        return UserOffBoardResponse.builder().userId(userId).build();
    }

    public List<UserDetailsResponse> getAllUsers() {
        return userRepository.getAllUsers().stream()
                .map(user -> UserDetailsResponse.builder()
                        .userId(user.getUserId())
                        .email(user.getEmail())
                        .build())
                .toList();
    }

    static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private static ApiException emailTaken() {
        return new ApiException(HttpStatus.CONFLICT, "Email is already registered");
    }

    private static UserOnboardResponse toResponse(UserEntity user, AuthenticationResponse tokens) {
        return UserOnboardResponse.builder()
                .userId(user.getUserId())
                .accessToken(tokens.getAccessToken())
                .refreshToken(tokens.getRefreshToken())
                .build();
    }

    private static KeyPair generateUserRSAKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
