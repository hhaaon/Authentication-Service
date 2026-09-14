package com.hao.auth.security;

public interface SecureTokenHasher {
    String hash(String rawToken);

    boolean matches(
            String rawToken,
            String tokenHash
    );
}


