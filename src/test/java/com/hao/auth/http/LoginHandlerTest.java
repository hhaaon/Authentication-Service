package com.hao.auth.http;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.PasswordHasher;
import com.hao.auth.security.SessionIdGenerator;
import com.hao.auth.security.SessionIdHasher;
import com.hao.auth.service.LoginService;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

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
    void handle_validCredentials_returns200AndSessionCookie()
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

        assertEquals(
                "session=raw-session-id; HttpOnly; Secure; SameSite=Lax; Path=/",
                exchange
                        .getResponseHeaders()
                        .getFirst("Set-Cookie")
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

        SessionIdGenerator sessionIdGenerator =
                new FakeSessionIdGenerator();

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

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
                        sessionIdGenerator,
                        sessionIdHasher,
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

    private static final class FakeSessionIdGenerator
            implements SessionIdGenerator {

        @Override
        public String generate() {
            return "raw-session-id";
        }
    }

    private static final class FakeSessionIdHasher
            implements SessionIdHasher {

        @Override
        public String hash(String rawSessionId) {
            return "hashed:" + rawSessionId;
        }
    }
}