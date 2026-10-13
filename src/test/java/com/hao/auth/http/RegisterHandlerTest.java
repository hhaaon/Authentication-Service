package com.hao.auth.http;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.domain.User;
import com.hao.auth.repository.DuplicateEmailException;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.PasswordHasher;
import com.hao.auth.service.RegistrationService;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RegisterHandlerTest {

    @Test
    void handle_nonPostRequest_returns405AndAllowPost()
            throws IOException {

        RegisterHandler handler = createHandler(false);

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

        RegisterHandler handler = createHandler(false);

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
    void handle_duplicateEmail_returns409()
            throws IOException {

        RegisterHandler handler = createHandler(true);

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
                409,
                exchange.responseStatus()
        );
    }

    @Test
    void handle_validRegistration_returns201()
            throws IOException {

        RegisterHandler handler = createHandler(false);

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
                201,
                exchange.responseStatus()
        );
    }

    @Test
    void handle_jsonNull_returns400()
            throws IOException {

        RegisterHandler handler =
                createHandler(false);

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

    private RegisterHandler createHandler(
            boolean duplicateEmail
    ) {
        FakeUserRepository userRepository =
                new FakeUserRepository();

        userRepository.setDuplicateEmail(
                duplicateEmail
        );

        PasswordHasher passwordHasher =
                new FakePasswordHasher();

        RegistrationService registrationService =
                new RegistrationService(
                        userRepository,
                        passwordHasher
                );

        return new RegisterHandler(
                new ObjectMapper(),
                registrationService
        );
    }

    private static final class FakeUserRepository
            implements UserRepository {

        private boolean duplicateEmail;

        void setDuplicateEmail(
                boolean duplicateEmail
        ) {
            this.duplicateEmail = duplicateEmail;
        }

        @Override
        public User save(User user) {
            if (duplicateEmail) {
                throw new DuplicateEmailException(
                        user.email(),
                        new RuntimeException(
                                "simulated duplicate"
                        )
                );
            }

            return new User(
                    1L,
                    user.email(),
                    user.passwordHash()
            );
        }

        @Override
        public Optional<User> findByEmail(
                String email
        ) {
            return Optional.empty();
        }

        @Override
        public Optional<User> findById(
                long userId
        ) {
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
            return hash(password)
                    .equals(passwordHash);
        }
    }
}