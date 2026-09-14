package com.hao.auth.service;

import com.hao.auth.security.SecureTokenHasher;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

public class LogoutServiceTest {
    @Test
    void logout_validSessionId_hashesAndDeletesSession() {
        //arrange
        FakeSessionRepository sessionRepository =
                new FakeSessionRepository();

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        LogoutService logoutService = new LogoutService(
                sessionRepository,
                secureTokenHasher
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

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        LogoutService logoutService = new LogoutService(
                sessionRepository,
                secureTokenHasher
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

        SecureTokenHasher secureTokenHasher =
                new FakeSecureTokenHasher();

        LogoutService logoutService = new LogoutService(
                sessionRepository,
                secureTokenHasher
        );

        //act
        logoutService.logout("       ");

        //assert
        assertNull(sessionRepository.deletedSessionHash());
    }
}
