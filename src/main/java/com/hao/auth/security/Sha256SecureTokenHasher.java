package com.hao.auth.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class Sha256SecureTokenHasher implements SecureTokenHasher {

    @Override
    public String hash(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new IllegalArgumentException("rawToken is required");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));

            StringBuilder hex = new StringBuilder(hashBytes.length * 2);

            for (byte b : hashBytes) {
                hex.append(String.format("%02x", b & 0xff));
            }

            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm is not available", e);
        }
    }

    @Override
    public boolean matches(
            String rawToken,
            String tokenHash
    ) {
        if (rawToken == null || tokenHash == null) {
            return false;
        }

        byte[] actual =
                hash(rawToken)
                        .getBytes(StandardCharsets.UTF_8);

        byte[] expected =
                tokenHash.getBytes(StandardCharsets.UTF_8);

        return MessageDigest.isEqual(
                actual,
                expected
        );
    }
}
