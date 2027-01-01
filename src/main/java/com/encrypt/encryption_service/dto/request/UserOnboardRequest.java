package com.encrypt.encryption_service.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;
import lombok.ToString;

@Data
public class UserOnboardRequest {
    @NotBlank
    @Email
    @Size(max = 254)
    private String email;
    @NotNull
    @Size(min = 12, max = 72)
    @ToString.Exclude
    private String password;
    private String name;
}
