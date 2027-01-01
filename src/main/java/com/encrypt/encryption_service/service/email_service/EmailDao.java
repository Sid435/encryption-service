package com.encrypt.encryption_service.service.email_service;

public interface EmailDao {
    /** @return whether the mail server accepted the message */
    boolean sendEmail(String to, EmailContent content, String attachmentName, byte[] attachment);
}
