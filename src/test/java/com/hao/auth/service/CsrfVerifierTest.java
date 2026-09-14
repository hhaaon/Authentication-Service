package com.hao.auth.service;

import com.hao.auth.security.SecureTokenHasher;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CsrfVerifierTest {

    @Test
    void verify_correctToken_doesNotThrow() {
        // arrange
        SecureTokenHasher tokenHasher =
                new FakeSecureTokenHasher();

        CsrfVerifier csrfVerifier =
                new CsrfVerifier(tokenHasher);

        AuthenticatedSession session =
                new AuthenticatedSession(
                        1L,
                        "hashed:raw-csrf-token"
                );

        // act + assert
        assertDoesNotThrow(
                () -> csrfVerifier.verify(
                        session,
                        "raw-csrf-token"
                )
        );
    }

    @Test
    void verify_wrongToken_throwsInvalidCsrfTokenException() {
        // arrange
        SecureTokenHasher tokenHasher =
                new FakeSecureTokenHasher();

        CsrfVerifier csrfVerifier =
                new CsrfVerifier(tokenHasher);

        AuthenticatedSession session =
                new AuthenticatedSession(
                        1L,
                        "hashed:raw-csrf-token"
                );

        // act + assert
        assertThrows(
                InvalidCsrfTokenException.class,
                () -> csrfVerifier.verify(
                        session,
                        "wrong-csrf-token"
                )
        );
    }

    @Test
    void verify_nullToken_throwsInvalidCsrfTokenException() {
        // arrange
        SecureTokenHasher tokenHasher =
                new FakeSecureTokenHasher();

        CsrfVerifier csrfVerifier =
                new CsrfVerifier(tokenHasher);

        AuthenticatedSession session =
                new AuthenticatedSession(
                        1L,
                        "hashed:raw-csrf-token"
                );

        // act + assert
        assertThrows(
                InvalidCsrfTokenException.class,
                () -> csrfVerifier.verify(
                        session,
                        null
                )
        );
    }

    @Test
    void verify_blankToken_throwsInvalidCsrfTokenException() {
        // arrange
        SecureTokenHasher tokenHasher =
                new FakeSecureTokenHasher();

        CsrfVerifier csrfVerifier =
                new CsrfVerifier(tokenHasher);

        AuthenticatedSession session =
                new AuthenticatedSession(
                        1L,
                        "hashed:raw-csrf-token"
                );

        // act + assert
        assertThrows(
                InvalidCsrfTokenException.class,
                () -> csrfVerifier.verify(
                        session,
                        "   "
                )
        );
    }

    private static final class FakeSecureTokenHasher
            implements SecureTokenHasher {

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
}