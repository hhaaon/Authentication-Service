package com.hao.auth.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class Sha256SessionIdHasher implements SessionIdHasher{

    @Override
    public String hash(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()) {
            throw new IllegalArgumentException("rawSessionId is required");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(rawSessionId.getBytes(StandardCharsets.UTF_8));

            StringBuilder hex = new StringBuilder(hashBytes.length * 2);

            for (byte b : hashBytes) {
                hex.append(String.format("%02x", b & 0xff));
            }

            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm is not available", e);
        }
    }
}
