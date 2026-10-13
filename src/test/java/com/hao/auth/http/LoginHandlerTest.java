package com.hao.auth.http;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.PasswordHasher;
import com.hao.auth.security.SecureTokenGenerator;
import com.hao.auth.security.SecureTokenHasher;
import com.hao.auth.service.LoginService;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class LoginHandlerTest {

    @Test
    void handle_nonPostRequest_returns405AndAllowPost()
            throws IOException {

        LoginHandler handler = createHandler();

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
    }

    @Test
    void handle_malformedJson_returns400()
            throws IOException {

        LoginHandler handler = createHandler();

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        "{\"email\":"
                );

        handler.handle(exchange);

        assertEquals(
                400,
                exchange.responseStatus()
        );
    }

    @Test
    void handle_invalidCredentials_returns401()
            throws IOException {

        LoginHandler handler = createHandler();

        String body = """
                {
                    "email": "alice@example.com",
                    "password": "wrong-password"
                }
                """;

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        body
                );

        handler.handle(exchange);

        assertEquals(
                401,
                exchange.responseStatus()
        );
    }

    @Test
    void handle_validCredentials_returns200AndSessionAndCsrfCookies()
            throws IOException {

        LoginHandler handler = createHandler();

        String body = """
                {
                    "email": "alice@example.com",
                    "password": "password123"
                }
                """;

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        body
                );

        handler.handle(exchange);

        assertEquals(
                200,
                exchange.responseStatus()
        );

        List<String> cookies =
                exchange.getResponseHeaders()
                        .get("Set-Cookie");

        assertTrue(
                cookies.contains(
                        "session=raw-session-id; HttpOnly; Secure; SameSite=Lax; Path=/"
                )
        );

        assertTrue(
                cookies.contains(
                        "csrf=raw-csrf-token; Secure; SameSite=Lax; Path=/"
                )
        );

        String csrfCookie = cookies.stream()
                .filter(cookie -> cookie.startsWith("csrf="))
                .findFirst()
                .orElseThrow();

        assertFalse(csrfCookie.contains("HttpOnly"));
    }

    @Test
    void handle_jsonNull_returns400()
            throws IOException {

        LoginHandler handler = createHandler();

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        "null"
                );

        handler.handle(exchange);

        assertEquals(
                400,
                exchange.responseStatus()
        );
    }

    private LoginHandler createHandler() {

        FakeUserRepository userRepository =
                new FakeUserRepository();

        userRepository.userToFind =
                new User(
                        1L,
                        "alice@example.com",
                        "hashed:password123"
                );

        PasswordHasher passwordHasher =
                new FakePasswordHasher();

        SessionRepository sessionRepository =
                new FakeSessionRepository();

        SecureTokenGenerator secureTokenGenerator =
                new FakeSecureTokenGenerator();

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        Clock clock =
                Clock.fixed(
                        Instant.parse(
                                "2026-09-08T10:00:00Z"
                        ),
                        ZoneOffset.UTC
                );

        LoginService loginService =
                new LoginService(
                        userRepository,
                        passwordHasher,
                        sessionRepository,
                        secureTokenGenerator,
                        secureTokenHasher,
                        clock
                );

        return new LoginHandler(
                new ObjectMapper(),
                loginService
        );
    }

    private static final class FakeUserRepository
            implements UserRepository {

        private User userToFind;

        @Override
        public User save(User user) {
            return user;
        }

        @Override
        public Optional<User> findByEmail(String email) {

            if (userToFind == null) {
                return Optional.empty();
            }

            if (!userToFind.email().equals(email)) {
                return Optional.empty();
            }

            return Optional.of(userToFind);
        }

        @Override
        public Optional<User> findById(long userId) {
            return Optional.empty();
        }
    }

    private static final class FakePasswordHasher
            implements PasswordHasher {

        @Override
        public String hash(String password) {
            return "hashed:" + password;
        }

        @Override
        public boolean matches(
                String password,
                String passwordHash
        ) {
            return hash(password).equals(passwordHash);
        }
    }

    private static final class FakeSessionRepository
            implements SessionRepository {

        private Session savedSession;

        @Override
        public Session save(Session session) {
            this.savedSession = session;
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
        }
    }

    private static final class FakeSecureTokenGenerator
            implements SecureTokenGenerator {

        private int callCount = 0;

        @Override
        public String generate() {
            callCount++;

            if (callCount == 1) {
                return "raw-session-id";
            }

            if (callCount == 2) {
                return "raw-csrf-token";
            }

            throw new IllegalStateException(
                    "Unexpected token generation"
            );
        }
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