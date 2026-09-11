package com.hao.auth.service;

import com.hao.auth.security.SessionIdHasher;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

public class LogoutServiceTest {
    @Test
    void logout_validSessionId_hashesAndDeletesSession() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

        LogoutService logoutService = new LogoutService(
                sessionRepository,
                sessionIdHasher
        );

        String rawSessionId = "raw-session-id";

        //act
        logoutService.logout(rawSessionId);

        //assert
        assertEquals(
                "hashed:raw-session-id",
                sessionRepository.deletedSessionHash()
        );
    }

    @Test
    void logout_nullSessionId_doesNothing() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

        LogoutService logoutService = new LogoutService(
                sessionRepository,
                sessionIdHasher
        );

        //act
        logoutService.logout(null);

        //assert
        assertNull(sessionRepository.deletedSessionHash());
    }

    @Test
    void logout_blankSessionId_doesNothing() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SessionIdHasher sessionIdHasher =
                new FakeSessionIdHasher();

        LogoutService logoutService = new LogoutService(
                sessionRepository,
                sessionIdHasher
        );

        //act
        logoutService.logout("       ");

        //assert
        assertNull(sessionRepository.deletedSessionHash());
    }
}
