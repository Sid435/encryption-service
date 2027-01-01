package com.encrypt.encryption_service.repository;

import com.encrypt.encryption_service.db.Keys;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface KeysRepository extends JpaRepository<Keys, Long> {
    /**
     * The oldest key is the one matching the user's public key. Accounts that hit an earlier
     * signup bug can have extra rows, which never matched and must be ignored.
     */
    Optional<Keys> findFirstByUser_UserIdOrderByIdAsc(String userId);
}
