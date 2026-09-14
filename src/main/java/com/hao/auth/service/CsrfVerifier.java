package com.hao.auth.service;

import com.hao.auth.security.SecureTokenHasher;

public class CsrfVerifier {

    private final SecureTokenHasher tokenHasher;

    public CsrfVerifier(
            SecureTokenHasher tokenHasher
    ) {
        this.tokenHasher = tokenHasher;
    }

    public void verify(
            AuthenticatedSession session,
            String rawCsrfToken
    ) {
        if (rawCsrfToken == null || rawCsrfToken.isBlank()) {
            throw new InvalidCsrfTokenException();
        }

        if (!tokenHasher.matches(
                rawCsrfToken,
                session.csrfTokenHash()
        )) {
            throw new InvalidCsrfTokenException();
        }
    }
}
