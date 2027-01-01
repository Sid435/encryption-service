package com.encrypt.encryption_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.ToString;

@Data
public class TokenRequest {
    @NotBlank
    @ToString.Exclude
    private String token;
}
