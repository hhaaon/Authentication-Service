package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SessionIdHasher;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.*;

public class SessionAuthenticationServiceTest {

    @Test
    void authenticate_validSession_refreshIdleExpirationAndReturnsUserId() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T10:00:00Z"),
                ZoneOffset.UTC
        );

        SessionAuthenticationService sessionAuthenticationService
                = new SessionAuthenticationService(
                        sessionRepository,
                        sessionIdHasher,
                        clock
                );

        String rawSessionId = "raw-session-id";
        String sessionHash = sessionIdHasher.hash(rawSessionId);
        Long userId = 123L;

        Session session = new Session(
                sessionHash,
                userId,
                Instant.parse("2026-09-08T09:00:00Z"),
                Instant.parse("2026-09-08T10:10:00Z"),
                Instant.parse("2026-09-08T18:00:00Z")
        );

        sessionRepository.setSessionToFind(session);
        //act
        Long returnedUserId  =
                sessionAuthenticationService.authenticate(
                rawSessionId
        );

        //assert
        assertEquals(123L, returnedUserId);
        assertEquals(
                "hashed:raw-session-id",
                sessionRepository.updatedSessionHash()
        );
        assertEquals(
                Instant.parse("2026-09-08T10:30:00Z"),
                sessionRepository.updatedIdleExpiresAt()
        );
        assertEquals(
                Instant.parse("2026-09-08T10:30:00Z"),
                session.idleExpiresAt()
        );
    }

    @Test
    void authenticate_nearAbsoluteExpiration_capsIdleExpirationAtAbsoluteExpiration() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T16:55:00Z"),
                ZoneOffset.UTC
        );

        SessionAuthenticationService sessionAuthenticationService
                = new SessionAuthenticationService(
                sessionRepository,
                sessionIdHasher,
                clock
        );

        String rawSessionId = "raw-session-id";
        String sessionHash = sessionIdHasher.hash(rawSessionId);
        Long userId = 123L;

        Session session = new Session(
                sessionHash,
                userId,
                Instant.parse("2026-09-08T09:00:00Z"),
                Instant.parse("2026-09-08T16:58:00Z"),
                Instant.parse("2026-09-08T17:00:00Z")
        );

        sessionRepository.setSessionToFind(session);
        //act
        Long returnedUserId  =
                sessionAuthenticationService.authenticate(
                        rawSessionId
                );

        //assert
        assertEquals(123L, returnedUserId);
        assertEquals(
                "hashed:raw-session-id",
                sessionRepository.updatedSessionHash()
        );
        assertEquals(
                Instant.parse("2026-09-08T17:00:00Z"),
                sessionRepository.updatedIdleExpiresAt()
        );
        assertEquals(
                Instant.parse("2026-09-08T17:00:00Z"),
                session.idleExpiresAt()
        );
    }

    @Test
    void authenticate_sessionNotFound_throwsUnauthenticatedException() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T16:55:00Z"),
                ZoneOffset.UTC
        );

        SessionAuthenticationService sessionAuthenticationService
                = new SessionAuthenticationService(
                sessionRepository,
                sessionIdHasher,
                clock
        );

        //act + assert
        assertThrows(
                UnauthenticatedException.class,
                () -> sessionAuthenticationService.authenticate("raw-session-id")
        );

        assertNull(sessionRepository.updatedSessionHash());
        assertNull(sessionRepository.updatedIdleExpiresAt());
    }
}
