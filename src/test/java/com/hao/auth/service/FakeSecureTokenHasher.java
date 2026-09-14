package com.hao.auth.service;

import com.hao.auth.security.SecureTokenHasher;

final class FakeSecureTokenHasher implements SecureTokenHasher {
    @Override
    public String hash(String rawToken) {
        return "hashed:" + rawToken;
    }

    @Override
    public boolean matches(
            String rawToken,
            String tokenHash
    ) {
        return hash(rawToken).equals(tokenHash);
    }
}
