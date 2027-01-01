package com.encrypt.encryption_service;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;

// Users are authenticated by JWT, so Boot's generated default user is not wanted.
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class EncryptionServiceApplication {

	public static void main(String[] args) {
		SpringApplication.run(EncryptionServiceApplication.class, args);
	}

}
