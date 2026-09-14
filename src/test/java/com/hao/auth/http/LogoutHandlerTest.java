package com.hao.auth.http;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SecureTokenHasher;
import com.hao.auth.service.LogoutService;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class LogoutHandlerTest {

    @Test
    void handle_nonPostRequest_returns405AndAllowPost()
            throws IOException {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(sessionRepository);

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "GET",
                        ""
                );

        handler.handle(exchange);

        assertEquals(
                405,
                exchange.responseStatus()
        );

        assertEquals(
                "POST",
                exchange
                        .getResponseHeaders()
                        .getFirst("Allow")
        );

        assertNull(
                sessionRepository.deletedSessionHash()
        );
    }

    @Test
    void handle_validSessionCookie_logsOutClearsCookieAndReturns204()
            throws IOException {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(sessionRepository);

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        ""
                );

        exchange.getRequestHeaders().add(
                "Cookie",
                "theme=dark; session=raw-session-id; language=en"
        );

        handler.handle(exchange);

        assertEquals(
                204,
                exchange.responseStatus()
        );

        assertEquals(
                "hashed:raw-session-id",
                sessionRepository.deletedSessionHash()
        );

        assertEquals(
                "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/",
                exchange
                        .getResponseHeaders()
                        .getFirst("Set-Cookie")
        );
    }

    @Test
    void handle_missingSessionCookie_clearsCookieAndReturns204()
            throws IOException {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(sessionRepository);

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        ""
                );

        handler.handle(exchange);

        assertEquals(
                204,
                exchange.responseStatus()
        );

        assertNull(
                sessionRepository.deletedSessionHash()
        );

        assertEquals(
                "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/",
                exchange
                        .getResponseHeaders()
                        .getFirst("Set-Cookie")
        );
    }

    private LogoutHandler createHandler(
            FakeSessionRepository sessionRepository
    ) {
        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        LogoutService logoutService =
                new LogoutService(
                        sessionRepository,
                        secureTokenHasher
                );

        return new LogoutHandler(
                logoutService
        );
    }

    private static final class FakeSessionRepository
            implements SessionRepository {

        private String deletedSessionHash;

        @Override
        public Session save(Session session) {
            return session;
        }

        @Override
        public Optional<Session> findValidBySessionHash(
                String sessionHash,
                Instant now
        ) {
            return Optional.empty();
        }

        @Override
        public void updateIdleExpiration(
                String sessionHash,
                Instant newIdleExpiresAt
        ) {
        }

        @Override
        public void deleteBySessionHash(
                String sessionHash
        ) {
            this.deletedSessionHash =
                    sessionHash;
        }

        String deletedSessionHash() {
            return deletedSessionHash;
        }
    }

    private static final class FakeSecureTokenHasher
            implements SecureTokenHasher {

        @Override
        public String hash(
                String rawToken
        ) {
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