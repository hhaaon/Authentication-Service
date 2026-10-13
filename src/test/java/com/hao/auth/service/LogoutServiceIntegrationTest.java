package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import com.hao.auth.repository.JdbcSessionRepository;
import com.hao.auth.repository.JdbcUserRepository;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.SecureTokenHasher;
import com.hao.auth.security.Sha256SecureTokenHasher;
import com.hao.auth.support.PostgresIntegrationTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.SQLException;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertTrue;


public class LogoutServiceIntegrationTest
        extends PostgresIntegrationTestSupport {

    private UserRepository userRepository;
    private SessionRepository sessionRepository;
    private SecureTokenHasher secureTokenHasher;
    private LogoutService logoutService;

    @BeforeEach
    void setUp() throws SQLException {

        DataSource dataSource = createDataSource();

        resetDatabase(dataSource);

        userRepository =
                new JdbcUserRepository(dataSource);

        sessionRepository =
                new JdbcSessionRepository(dataSource);

        secureTokenHasher =
                new Sha256SecureTokenHasher();

        logoutService =
                new LogoutService(
                        sessionRepository,
                        secureTokenHasher
                );
    }

    @Test
    void logout_persistedSession_deletesSession() {
        //arrange
        User user = userRepository.save(
                new User(
                        null,
                        "alice@example.com",
                        "fake-password-hash"
                )
        );

        String rawSessionId = "some-test-session-secret";
        String sessionHash = secureTokenHasher.hash(rawSessionId);


        sessionRepository.save(
                new Session(
                        sessionHash,
                        user.id(),
                        "c".repeat(64),
                        Instant.parse("2026-09-08T09:00:00Z"),
                        Instant.parse("2026-09-08T10:10:00Z"),
                        Instant.parse("2026-09-08T18:00:00Z")
                )
        );

        Instant now =
                Instant.parse("2026-09-08T10:00:00Z");

        //act + assert
        assertTrue(
                sessionRepository
                        .findValidBySessionHash(sessionHash, now)
                        .isPresent()
        );

        logoutService.logout(rawSessionId);

        assertTrue(
                sessionRepository
                        .findValidBySessionHash(sessionHash, now)
                        .isEmpty()
        );

    }
}
