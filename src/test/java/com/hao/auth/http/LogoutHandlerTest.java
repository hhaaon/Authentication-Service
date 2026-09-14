package com.hao.auth.http;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SecureTokenHasher;
import com.hao.auth.service.AuthenticatedSession;
import com.hao.auth.service.CsrfVerifier;
import com.hao.auth.service.LogoutService;
import com.hao.auth.service.SessionAuthenticator;
import com.hao.auth.service.UnauthenticatedException;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LogoutHandlerTest {

    @Test
    void handle_nonPostRequest_returns405AndAllowPost() throws Exception {
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(
                        sessionRepository,
                        new FakeSessionAuthenticator()
                );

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
                exchange.getResponseHeaders()
                        .getFirst("Allow")
        );

        assertNull(
                sessionRepository.deletedSessionHash
        );
    }

    @Test
    void handle_missingSessionCookie_returns204AndClearsBothCookies()
            throws Exception {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(
                        sessionRepository,
                        new FakeSessionAuthenticator()
                );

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
                sessionRepository.deletedSessionHash
        );

        List<String> cookies =
                exchange.getResponseHeaders()
                        .get("Set-Cookie");

        assertEquals(
                2,
                cookies.size()
        );

        assertTrue(
                cookies.contains(
                        "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/"
                )
        );

        assertTrue(
                cookies.contains(
                        "csrf=; Max-Age=0; Secure; SameSite=Lax; Path=/"
                )
        );
    }

    @Test
    void handle_invalidSession_returns204AndClearsBothCookies()
            throws Exception {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        FakeSessionAuthenticator authenticator =
                new FakeSessionAuthenticator();

        authenticator.authenticated = false;

        LogoutHandler handler =
                createHandler(
                        sessionRepository,
                        authenticator
                );

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        ""
                );

        exchange.getRequestHeaders().add(
                "Cookie",
                "session=invalid-session"
        );

        handler.handle(exchange);

        assertEquals(
                204,
                exchange.responseStatus()
        );

        assertNull(
                sessionRepository.deletedSessionHash
        );

        List<String> cookies =
                exchange.getResponseHeaders()
                        .get("Set-Cookie");

        assertEquals(
                2,
                cookies.size()
        );

        assertTrue(
                cookies.contains(
                        "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/"
                )
        );

        assertTrue(
                cookies.contains(
                        "csrf=; Max-Age=0; Secure; SameSite=Lax; Path=/"
                )
        );
    }

    @Test
    void handle_validSessionMissingCsrf_returns403AndDoesNotLogout()
            throws Exception {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(
                        sessionRepository,
                        new FakeSessionAuthenticator()
                );

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        ""
                );

        exchange.getRequestHeaders().add(
                "Cookie",
                "session=raw-session-id"
        );

        handler.handle(exchange);

        assertEquals(
                403,
                exchange.responseStatus()
        );

        assertNull(
                sessionRepository.deletedSessionHash
        );

        List<String> cookies =
                exchange.getResponseHeaders()
                        .getOrDefault(
                                "Set-Cookie",
                                List.of()
                        );

        assertTrue(
                cookies.isEmpty()
        );
    }

    @Test
    void handle_validSessionWrongCsrf_returns403AndDoesNotLogout()
            throws Exception {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(
                        sessionRepository,
                        new FakeSessionAuthenticator()
                );

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        ""
                );

        exchange.getRequestHeaders().add(
                "Cookie",
                "session=raw-session-id"
        );

        exchange.getRequestHeaders().add(
                "X-CSRF-Token",
                "wrong-csrf-token"
        );

        handler.handle(exchange);

        assertEquals(
                403,
                exchange.responseStatus()
        );

        assertNull(
                sessionRepository.deletedSessionHash
        );

        List<String> cookies =
                exchange.getResponseHeaders()
                        .getOrDefault(
                                "Set-Cookie",
                                List.of()
                        );

        assertTrue(
                cookies.isEmpty()
        );
    }

    @Test
    void handle_validSessionAndCsrf_logsOutClearsCookiesAndReturns204()
            throws Exception {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        LogoutHandler handler =
                createHandler(
                        sessionRepository,
                        new FakeSessionAuthenticator()
                );

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        ""
                );

        exchange.getRequestHeaders().add(
                "Cookie",
                "session=raw-session-id"
        );

        exchange.getRequestHeaders().add(
                "X-CSRF-Token",
                "raw-csrf-token"
        );

        handler.handle(exchange);

        assertEquals(
                204,
                exchange.responseStatus()
        );

        assertEquals(
                "hashed:raw-session-id",
                sessionRepository.deletedSessionHash
        );

        List<String> cookies =
                exchange.getResponseHeaders()
                        .get("Set-Cookie");

        assertEquals(
                2,
                cookies.size()
        );

        assertTrue(
                cookies.contains(
                        "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/"
                )
        );

        assertTrue(
                cookies.contains(
                        "csrf=; Max-Age=0; Secure; SameSite=Lax; Path=/"
                )
        );
    }

    private LogoutHandler createHandler(
            FakeSessionRepository sessionRepository,
            SessionAuthenticator sessionAuthenticator
    ) {
        SecureTokenHasher tokenHasher =
                new FakeSecureTokenHasher();

        CsrfVerifier csrfVerifier =
                new CsrfVerifier(
                        tokenHasher
                );

        LogoutService logoutService =
                new LogoutService(
                        sessionRepository,
                        tokenHasher
                );

        return new LogoutHandler(
                sessionAuthenticator,
                csrfVerifier,
                logoutService
        );
    }

    private static final class FakeSessionAuthenticator
            implements SessionAuthenticator {

        private boolean authenticated = true;

        @Override
        public AuthenticatedSession authenticate(
                String rawSessionId
        ) {
            if (!authenticated) {
                throw new UnauthenticatedException();
            }

            if (!"raw-session-id".equals(rawSessionId)) {
                throw new UnauthenticatedException();
            }

            return new AuthenticatedSession(
                    1L,
                    "hashed:raw-csrf-token"
            );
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
            return hash(rawToken)
                    .equals(tokenHash);
        }
    }

    private static final class FakeSessionRepository
            implements SessionRepository {

        private String deletedSessionHash;

        @Override
        public Session save(
                Session session
        ) {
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
            deletedSessionHash =
                    sessionHash;
        }
    }
}