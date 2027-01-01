package com.encrypt.encryption_service.dto.response;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class FileDecodeResponse {
    private String decodeFile; // The decrypted file, base64 encoded
}
