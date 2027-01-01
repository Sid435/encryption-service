package com.encrypt.encryption_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.ToString;

@Data
public class UserLoginRequest {
    @NotBlank
    private String email;
    @NotBlank
    @ToString.Exclude
    private String password;
}
