package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.security.SecureTokenHasher;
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

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T10:00:00Z"),
                ZoneOffset.UTC
        );

        SessionAuthenticationService sessionAuthenticationService
                = new SessionAuthenticationService(
                        sessionRepository,
                secureTokenHasher,
                        clock
                );

        String rawSessionId = "raw-session-id";
        String sessionHash = secureTokenHasher.hash(rawSessionId);
        Long userId = 123L;

        Session session = new Session(
                sessionHash,
                userId,
                "c".repeat(64),
                Instant.parse("2026-09-08T09:00:00Z"),
                Instant.parse("2026-09-08T10:10:00Z"),
                Instant.parse("2026-09-08T18:00:00Z")
        );

        sessionRepository.setSessionToFind(session);
        //act
        AuthenticatedSession authenticated  =
                sessionAuthenticationService.authenticate(
                        rawSessionId
                );

        //assert
        assertEquals(123L, authenticated.userId());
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

        assertEquals(
                session.csrfTokenHash(),
                authenticated.csrfTokenHash()
        );
    }

    @Test
    void authenticate_nearAbsoluteExpiration_capsIdleExpirationAtAbsoluteExpiration() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T16:55:00Z"),
                ZoneOffset.UTC
        );

        SessionAuthenticationService sessionAuthenticationService
                = new SessionAuthenticationService(
                sessionRepository,
                secureTokenHasher,
                clock
        );

        String rawSessionId = "raw-session-id";
        String sessionHash = secureTokenHasher.hash(rawSessionId);
        Long userId = 123L;

        Session session = new Session(
                sessionHash,
                userId,
                "c".repeat(64),
                Instant.parse("2026-09-08T09:00:00Z"),
                Instant.parse("2026-09-08T16:58:00Z"),
                Instant.parse("2026-09-08T17:00:00Z")
        );

        sessionRepository.setSessionToFind(session);
        //act
        AuthenticatedSession authenticated  =
                sessionAuthenticationService.authenticate(
                        rawSessionId
                );

        //assert
        assertEquals(123L, authenticated.userId());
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
        assertEquals(
                session.csrfTokenHash(),
                authenticated.csrfTokenHash()
        );
    }

    @Test
    void authenticate_sessionNotFound_throwsUnauthenticatedException() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T16:55:00Z"),
                ZoneOffset.UTC
        );

        SessionAuthenticationService sessionAuthenticationService
                = new SessionAuthenticationService(
                sessionRepository,
                secureTokenHasher,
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

    @Test
    void authenticate_sessionAlreadyExtendedByConcurrentRequest_doesNotMoveExpirationBackward() {
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        Clock clock =
                Clock.fixed(
                        Instant.parse(
                                "2026-09-08T10:00:00Z"
                        ),
                        ZoneOffset.UTC
                );

        SessionAuthenticationService service =
                new SessionAuthenticationService(
                        sessionRepository,
                        secureTokenHasher,
                        clock
                );

        String rawSessionId =
                "raw-session-id";

        String sessionHash =
                secureTokenHasher.hash(
                        rawSessionId
                );

        Session session =
                new Session(
                        sessionHash,
                        123L,
                        "c".repeat(64),
                        Instant.parse(
                                "2026-09-08T09:00:00Z"
                        ),
                        Instant.parse(
                                "2026-09-08T10:35:00Z"
                        ),
                        Instant.parse(
                                "2026-09-08T18:00:00Z"
                        )
                );

        sessionRepository.setSessionToFind(
                session
        );

        AuthenticatedSession authenticated =
                assertDoesNotThrow(
                        () -> service.authenticate(
                                rawSessionId
                        )
                );

        assertEquals(
                123L,
                authenticated.userId()
        );

        assertEquals(
                Instant.parse(
                        "2026-09-08T10:35:00Z"
                ),
                session.idleExpiresAt()
        );

        assertNull(
                sessionRepository.updatedSessionHash()
        );

        assertNull(
                sessionRepository.updatedIdleExpiresAt()
        );
    }
}
