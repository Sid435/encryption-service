package com.encrypt.encryption_service.controller;

import com.encrypt.encryption_service.db.UserEntity;
import com.encrypt.encryption_service.dto.response.AppResponse;
import com.encrypt.encryption_service.dto.response.FileDecodeResponse;
import com.encrypt.encryption_service.dto.response.FileEncodeResponse;
import com.encrypt.encryption_service.exception.ApiException;
import com.encrypt.encryption_service.service.FileService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.security.GeneralSecurityException;

@RestController
@RequestMapping("/file")
@RequiredArgsConstructor
public class FileController {
    private final FileService fileService;

    @PostMapping(value = "/encode", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public AppResponse<FileEncodeResponse> encodeFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("receiverEmail") String receiverEmail) throws IOException, GeneralSecurityException {
        return AppResponse.ok(fileService.encodeFile(receiverEmail, file));
    }

    /** Always uses the caller's own key. userId is optional and only accepted if it matches. */
    @PostMapping(value = "/decrypt", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public AppResponse<FileDecodeResponse> decodeFile(
            @AuthenticationPrincipal UserEntity user,
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "userId", required = false) String userId) throws IOException {
        if (userId != null && !userId.equals(user.getUserId())) {
            throw new ApiException(HttpStatus.FORBIDDEN, "You can only decrypt your own files");
        }
        return AppResponse.ok(fileService.decryptFile(user.getUserId(), file));
    }
}
