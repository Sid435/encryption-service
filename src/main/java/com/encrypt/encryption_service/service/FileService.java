package com.encrypt.encryption_service.service;

import com.encrypt.encryption_service.db.Keys;
import com.encrypt.encryption_service.db.UserEntity;
import com.encrypt.encryption_service.dto.response.FileDecodeResponse;
import com.encrypt.encryption_service.dto.response.FileEncodeResponse;
import com.encrypt.encryption_service.exception.ApiException;
import com.encrypt.encryption_service.repository.KeysRepository;
import com.encrypt.encryption_service.repository.UserRepository;
import com.encrypt.encryption_service.service.email_service.EmailImpl;
import com.encrypt.encryption_service.service.encrypt_decrypt.Crypt;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Base64;

@Service
@Slf4j
@RequiredArgsConstructor
public class FileService {
    private final UserRepository userRepository;
    private final KeysRepository keysRepository;
    private final Crypt crypt;
    private final EmailImpl emailDao;

    public FileEncodeResponse encodeFile(String receiverEmail, MultipartFile file)
            throws IOException, GeneralSecurityException {
        requireContent(file);
        UserEntity receiver = userRepository.getUserByEmail(UserService.normalizeEmail(receiverEmail))
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Receiver is not registered"));

        byte[] encrypted = crypt.encrypt(file.getBytes(), receiver.getPublicKey());
        boolean emailSent = emailDao.sendFileEmail(attachmentName(file), encrypted, receiver.getEmail());

        return FileEncodeResponse.builder()
                .receiverEmail(receiver.getEmail())
                .fileEncode(Base64.getEncoder().encodeToString(encrypted))
                .emailSent(emailSent)
                .build();
    }

    /** @param userId must be the authenticated user: this selects the private key */
    public FileDecodeResponse decryptFile(String userId, MultipartFile file) throws IOException {
        requireContent(file);
        Keys keys = keysRepository.findFirstByUser_UserIdOrderByIdAsc(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "No key found for this user"));
        try {
            byte[] decrypted = crypt.decrypt(file.getBytes(), keys.getPrivateKey());
            return FileDecodeResponse.builder()
                    .decodeFile(Base64.getEncoder().encodeToString(decrypted))
                    .build();
        } catch (GeneralSecurityException e) {
            log.warn("File decryption failed: {}", e.getClass().getSimpleName());
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "File could not be decrypted: it is damaged or was encrypted for someone else");
        }
    }

    private static void requireContent(MultipartFile file) {
        if (file.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "File is empty");
        }
    }

    /** The client controls the original name, so drop any path and control characters. */
    private static String attachmentName(MultipartFile file) {
        String name = file.getOriginalFilename() == null ? "" : file.getOriginalFilename();
        name = StringUtils.getFilename(name.replace('\\', '/')).replaceAll("\\p{Cntrl}", "");
        return name.isBlank() ? "file" : name;
    }
}
