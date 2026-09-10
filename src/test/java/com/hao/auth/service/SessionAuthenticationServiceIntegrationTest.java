package com.hao.auth.service;

import com.hao.auth.config.DatabaseConfig;
import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import com.hao.auth.repository.JdbcSessionRepository;
import com.hao.auth.repository.JdbcUserRepository;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.SessionIdHasher;
import com.hao.auth.security.Sha256SessionIdHasher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class SessionAuthenticationServiceIntegrationTest {
    private DataSource dataSource;
    private UserRepository userRepository;
    private SessionRepository sessionRepository;
    private SessionIdHasher sessionIdHasher;
    private SessionAuthenticationService
            sessionAuthenticationService;
    private Clock clock;

    @BeforeEach
    void Setup() throws SQLException {
        dataSource = DatabaseConfig.createDataSource(
                "127.0.0.1",
                5433,
                "authentication_service_test",
                "postgres",
                System.getenv("DB_PASSWORD")
        );

        String sql = """
                TRUNCATE TABLE sessions, users RESTART IDENTITY CASCADE;
                """;
        try (
                Connection connection = dataSource.getConnection();
                Statement statement = connection.createStatement();
        ){
            statement.execute(sql);
        }

        userRepository =
                new JdbcUserRepository(dataSource);
        sessionRepository = new JdbcSessionRepository(dataSource);
        sessionIdHasher = new Sha256SessionIdHasher();
        clock = Clock.fixed(
                Instant.parse("2026-09-08T10:00:00Z"),
                ZoneOffset.UTC
        );
        sessionAuthenticationService =
                new SessionAuthenticationService(
                        sessionRepository,
                        sessionIdHasher,
                        clock
                );
    }

    @Test
    void authenticate_validPersistedSession_refreshesIdleExpirationAndReturnsUserId() {
        //arrange
        User user = userRepository.save(
                new User(
                        null,
                        "alice@example.com",
                        "fake-password-hash"
                )
        );

        String rawSessionId = "some-test-session-secret";
        String sessionHash = sessionIdHasher.hash(rawSessionId);

        Session session = sessionRepository.save(
                new Session(
                        sessionHash,
                        user.id(),
                        Instant.parse("2026-09-08T09:00:00Z"),
                        Instant.parse("2026-09-08T10:10:00Z"),
                        Instant.parse("2026-09-08T18:00:00Z")
                )
        );

        //act
        Long found = sessionAuthenticationService.authenticate(rawSessionId);
        Session foundSession = sessionRepository
                .findValidBySessionHash(
                        sessionHash,
                        clock.instant()
                )
                .orElseThrow();

        //assert
        assertEquals(user.id(), found);
        assertEquals(
                Instant.parse("2026-09-08T10:30:00Z"),
                foundSession.idleExpiresAt());
    }
}
