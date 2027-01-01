package com.encrypt.encryption_service.exception;

import lombok.Getter;
import org.springframework.http.HttpStatus;

/** An expected failure. The message is returned to the client, so keep internals out of it. */
@Getter
public class ApiException extends RuntimeException {
    private final HttpStatus status;

    public ApiException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }
}
