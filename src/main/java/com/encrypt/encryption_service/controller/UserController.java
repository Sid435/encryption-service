package com.encrypt.encryption_service.controller;

import com.encrypt.encryption_service.db.UserEntity;
import com.encrypt.encryption_service.dto.request.TokenRequest;
import com.encrypt.encryption_service.dto.request.UserLoginRequest;
import com.encrypt.encryption_service.dto.request.UserOffBoardRequest;
import com.encrypt.encryption_service.dto.request.UserOnboardRequest;
import com.encrypt.encryption_service.dto.response.AppResponse;
import com.encrypt.encryption_service.dto.response.AuthenticationResponse;
import com.encrypt.encryption_service.dto.response.UserDetailsResponse;
import com.encrypt.encryption_service.dto.response.UserOffBoardResponse;
import com.encrypt.encryption_service.dto.response.UserOnboardResponse;
import com.encrypt.encryption_service.exception.ApiException;
import com.encrypt.encryption_service.service.AuthService;
import com.encrypt.encryption_service.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/user")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;
    private final AuthService authService;

    @PostMapping("/signup")
    public AppResponse<UserOnboardResponse> signUp(@Valid @RequestBody UserOnboardRequest request) {
        return AppResponse.ok(userService.signUp(request));
    }

    @PostMapping("/login")
    public AppResponse<UserOnboardResponse> login(@Valid @RequestBody UserLoginRequest request) {
        return AppResponse.ok(userService.login(request));
    }

    @PostMapping("/refresh")
    public AppResponse<AuthenticationResponse> refresh(@Valid @RequestBody TokenRequest request) {
        return AppResponse.ok(authService.refresh(request.getToken()));
    }

    @PostMapping("/logout")
    public AppResponse<Void> logout(@AuthenticationPrincipal UserEntity user, Authentication authentication) {
        authService.logout(user.getUserId(), (String) authentication.getCredentials());
        return AppResponse.ok(null);
    }

    /** Deletes the caller's own account. The body is optional; a userId in it must match. */
    @DeleteMapping("/delete")
    public AppResponse<UserOffBoardResponse> signOff(
            @AuthenticationPrincipal UserEntity user,
            @RequestBody(required = false) UserOffBoardRequest request) {
        if (request != null && request.getUserId() != null && !request.getUserId().equals(user.getUserId())) {
            throw new ApiException(HttpStatus.FORBIDDEN, "You can only delete your own account");
        }
        return AppResponse.ok(userService.signOff(user.getUserId()));
    }

    @GetMapping("/")
    @PreAuthorize("hasRole('ADMIN')")
    public AppResponse<List<UserDetailsResponse>> getAllUsers() {
        return AppResponse.ok(userService.getAllUsers());
    }

    @PostMapping("/token/validate")
    public AppResponse<Boolean> validateToken(@Valid @RequestBody TokenRequest request) {
        return AppResponse.ok(userService.validateToken(request.getToken()));
    }
}
