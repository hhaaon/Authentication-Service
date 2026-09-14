package com.hao.auth.security;

import java.security.SecureRandom;
import java.util.Base64;

public class SecureRandomTokenGenerator
    implements SecureTokenGenerator {

    private static final int SESSION_ID_BYTES = 32;

    private final SecureRandom secureRandom;

    public SecureRandomTokenGenerator() {
        this.secureRandom = new SecureRandom();
    }

    @Override
    public String generate() {
        byte[] bytes = new byte[SESSION_ID_BYTES];

        secureRandom.nextBytes(bytes);

        return Base64.getUrlEncoder().
                withoutPadding().
                encodeToString(bytes);
    }
}
