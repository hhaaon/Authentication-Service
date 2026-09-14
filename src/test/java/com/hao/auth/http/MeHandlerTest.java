package com.hao.auth.http;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.domain.User;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.service.CurrentUser;
import com.hao.auth.service.CurrentUserService;
import com.hao.auth.service.SessionAuthenticator;
import com.hao.auth.service.UnauthenticatedException;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MeHandlerTest {

    @Test
    void handle_nonGetRequest_returns405AndAllowGet()
            throws IOException {

        MeHandler handler = createHandler();

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "POST",
                        ""
                );

        handler.handle(exchange);

        assertEquals(
                405,
                exchange.responseStatus()
        );

        assertEquals(
                "GET",
                exchange
                        .getResponseHeaders()
                        .getFirst("Allow")
        );
    }

    @Test
    void handle_missingSessionCookie_returns401()
            throws IOException {

        MeHandler handler = createHandler();

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "GET",
                        ""
                );

        handler.handle(exchange);

        assertEquals(
                401,
                exchange.responseStatus()
        );
    }

    @Test
    void handle_invalidSession_returns401()
            throws IOException {

        MeHandler handler = createHandler();

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "GET",
                        ""
                );

        exchange.getRequestHeaders().add(
                "Cookie",
                "session=invalid-session-id"
        );

        handler.handle(exchange);

        assertEquals(
                401,
                exchange.responseStatus()
        );
    }

    @Test
    void handle_validSession_returns200AndCurrentUserJson()
            throws IOException {

        ObjectMapper objectMapper =
                new ObjectMapper();

        MeHandler handler =
                createHandler(objectMapper);

        FakeHttpExchange exchange =
                new FakeHttpExchange(
                        "GET",
                        ""
                );

        exchange.getRequestHeaders().add(
                "Cookie",
                "theme=dark; session=raw-session-id; language=en"
        );

        handler.handle(exchange);

        assertEquals(
                200,
                exchange.responseStatus()
        );

        assertEquals(
                "application/json",
                exchange
                        .getResponseHeaders()
                        .getFirst("Content-Type")
        );

        CurrentUser response =
                objectMapper.readValue(
                        exchange.responseBodyBytes(),
                        CurrentUser.class
                );

        assertEquals(
                1L,
                response.id()
        );

        assertEquals(
                "alice@example.com",
                response.email()
        );
    }

    private MeHandler createHandler() {
        return createHandler(
                new ObjectMapper()
        );
    }

    private MeHandler createHandler(
            ObjectMapper objectMapper
    ) {

        FakeSessionAuthenticator sessionAuthenticator =
                new FakeSessionAuthenticator();

        FakeUserRepository userRepository =
                new FakeUserRepository();

        userRepository.setUserToFind(
                new User(
                        1L,
                        "alice@example.com",
                        "hashed-password"
                )
        );

        CurrentUserService currentUserService =
                new CurrentUserService(
                        sessionAuthenticator,
                        userRepository
                );

        return new MeHandler(
                currentUserService,
                objectMapper
        );
    }

    private static final class FakeSessionAuthenticator
            implements SessionAuthenticator {

        @Override
        public long authenticate(
                String rawSessionId
        ) {
            if (!"raw-session-id".equals(rawSessionId)) {
                throw new UnauthenticatedException();
            }

            return 1L;
        }
    }

    private static final class FakeUserRepository
            implements UserRepository {

        private User userToFind;

        void setUserToFind(User user) {
            this.userToFind = user;
        }

        @Override
        public User save(User user) {
            return user;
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
            if (userToFind == null) {
                return Optional.empty();
            }

            if (userToFind.id() == null
                    || userToFind.id() != userId) {
                return Optional.empty();
            }

            return Optional.of(userToFind);
        }
    }
}