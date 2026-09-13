package com.hao.auth.http;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SessionIdHasher;
import com.hao.auth.service.SessionAuthenticationService;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class MeHandlerTest {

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
                "theme=dark; session=123; language=en"
        );

        handler.handle(exchange);

        assertEquals(
                401,
                exchange.responseStatus()
        );
    }

    @Test
    void handle_validSession_returns200()
            throws IOException {
        MeHandler handler = createHandler();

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
    }

    private MeHandler createHandler() {

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        sessionRepository.setSessionToFind(
                new Session(
                        "hashed:raw-session-id",
                        1L,
                        Instant.parse("2026-09-08T10:00:00Z"),
                        Instant.parse("2026-09-08T10:30:00Z"),
                        Instant.parse("2026-09-08T18:00:00Z")

                )
        );

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

        Clock clock =
                Clock.fixed(
                        Instant.parse(
                                "2026-09-08T10:00:00Z"
                        ),
                        ZoneOffset.UTC
                );

        SessionAuthenticationService
                sessionAuthenticationService =
                new SessionAuthenticationService(
                        sessionRepository,
                        sessionIdHasher,
                        clock
                );

        return new MeHandler(
                sessionAuthenticationService
        );
    }

    private static final class FakeSessionRepository
            implements SessionRepository {

        private Session sessionToFind;

        public void setSessionToFind(Session session) {
            this.sessionToFind = session;
        }

        @Override
        public Session save(Session session) {
            return session;
        }

        @Override
        public Optional<Session> findValidBySessionHash(
                String sessionHash,
                Instant now
        ) {
            return sessionHash.equals(sessionToFind.sessionHash())
                    ? Optional.of(sessionToFind)
                    : Optional.empty();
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

        public Session sessionToFind() {
            return sessionToFind;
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
