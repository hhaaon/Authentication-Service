package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import com.hao.auth.security.PasswordHasher;
import com.hao.auth.security.SecureTokenGenerator;
import com.hao.auth.security.SecureTokenHasher;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.*;

public class LoginServiceTest {
    @Test
    void authenticate_correctCredentials_createsSessionAndReturnsLoginResult() {
        // arrange
        FakeUserRepository userRepository = new FakeUserRepository();

        userRepository.setUserToFind(
                new User(
                        1L,
                        "alice@example.com",
                        "hashed:secret123"
                )
        );

        PasswordHasher passwordHasher = new RecordingPasswordHasher();
        FakeSessionRepository sessionRepository = new FakeSessionRepository();
        SecureTokenGenerator secureTokenGenerator = new FakeSecureTokenGenerator();
        SecureTokenHasher secureTokenHasher = new FakeSecureTokenHasher();
        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T10:00:00Z"),
                ZoneOffset.UTC
        );

        LoginService loginService = new LoginService(
                userRepository,
                passwordHasher,
                sessionRepository,
                secureTokenGenerator,
                secureTokenHasher,
                clock
                );

        // act
        LoginResult result = loginService.authenticate(
                "    Alice@example.com     ",
                "secret123");

        Session savedSession = sessionRepository.savedSession();

        // assert
        assertEquals("alice@example.com", result.user().email());
        assertEquals("hashed:secret123", result.user().passwordHash());
        assertEquals("raw-session-id", result.rawSessionId());
        assertNotNull(savedSession);
        assertEquals(
                "hashed:raw-session-id",
                savedSession.
                        sessionHash());
        assertNotEquals(
                result.rawSessionId(),
                savedSession.sessionHash()
        );
        assertEquals(1L,
                savedSession.userId()
                );
        assertEquals(
                Instant.parse("2026-09-08T10:00:00Z"),
                savedSession.
                        createdAt()
                );
        assertEquals(
                Instant.parse("2026-09-08T10:30:00Z"),
                savedSession.
                        idleExpiresAt()
        );
        assertEquals(
                Instant.parse("2026-09-08T18:00:00Z"),
                savedSession.
                        absoluteExpiresAt()
        );
    }

    @Test
    void authenticate_wrongPassword_throwsInvalidCredentialsException() {
        //arrange
        FakeUserRepository userRepository = new FakeUserRepository();

        userRepository.setUserToFind(
                new User(
                        1L,
                        "alice@example.com",
                        "hashed:secret123"
                )
        );
        PasswordHasher passwordHasher = new RecordingPasswordHasher();

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SecureTokenGenerator secureTokenGenerator =
                new FakeSecureTokenGenerator();

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T10:00:00Z"),
                ZoneOffset.UTC
        );

        LoginService loginService = new LoginService(
                userRepository,
                passwordHasher,
                sessionRepository,
                secureTokenGenerator,
                secureTokenHasher,
                clock
        );

        //act + assert
        assertThrows(InvalidCredentialsException.class, () -> {
            loginService.authenticate("     Alice@example.com", "randompassword");
        });

        assertNull(sessionRepository.savedSession());
    }

    @Test
    void authenticate_unknownEmail_performsDummyVerificationAndThrowsInvalidCredentialsException() {
        //arrange
        FakeUserRepository userRepository = new FakeUserRepository();

        RecordingPasswordHasher passwordHasher = new RecordingPasswordHasher();

        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SecureTokenGenerator secureTokenGenerator =
                new FakeSecureTokenGenerator();

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        Clock clock = Clock.fixed(
                Instant.parse("2026-09-08T10:00:00Z"),
                ZoneOffset.UTC
        );

        LoginService service = new LoginService(
                userRepository,
                passwordHasher,
                sessionRepository,
                secureTokenGenerator,
                secureTokenHasher,
                clock
        );

        //act + assert
        assertThrows(InvalidCredentialsException.class, () -> {
            service.authenticate("nobody@example.com", "secret123");
        });

        assertEquals("hashed:dummy-password-for-timing", passwordHasher.lastCheckedHash());
        assertNull(sessionRepository.savedSession());
    }
}
