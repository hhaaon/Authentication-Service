package com.hao.auth.repository;

import com.hao.auth.config.DatabaseConfig;
import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class JdbcSessionRepositoryIntegrationTest {
    private DataSource dataSource;
    private SessionRepository sessionRepository;
    private UserRepository userRepository;

    @BeforeEach
    void setUp() throws SQLException {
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
                Statement statement = connection.createStatement()
        ){
            statement.execute(sql);
        }

        userRepository = new JdbcUserRepository(dataSource);
        sessionRepository = new JdbcSessionRepository(dataSource);
    }

    @Test
    void save_validSession_persistsSuccessfully() throws SQLException {
        //arrange
        User user = userRepository.save(
                new User(
                        null,
                        "alice@example.com",
                        "fake-hash"
                )
        );

        Instant now =
                Instant.parse("2026-09-08T10:00:00Z");


        Session session = new Session(
                "a".repeat(64),
                user.id(),
                "c".repeat(64),
                now,
                now.plus(Duration.ofMinutes(30)),
                now.plus(Duration.ofHours(8))
        );

        //act
        sessionRepository.save(session);

        Session found = sessionRepository
                .findValidBySessionHash(
                        session.sessionHash(),
                        now
                )
                .orElseThrow();

        //assert
        assertEquals(session.sessionHash(), found.sessionHash());
        assertEquals(session.userId(), found.userId());
        assertEquals(session.csrfTokenHash(), found.csrfTokenHash());
        assertEquals(session.createdAt(), found.createdAt());
        assertEquals(session.idleExpiresAt(), found.idleExpiresAt());
        assertEquals(session.absoluteExpiresAt(), found.absoluteExpiresAt());
    }

    @Test
    void findValidBySessionHash_idleExpired_returnsEmpty() throws SQLException {
        //arrange
        User user = userRepository.save(
                new User(
                        null,
                        "alice@example.com",
                        "fake-hash"
                )
        );

        Instant now =
                Instant.parse("2026-09-08T10:00:00Z");

        Session session = new Session(
                "a".repeat(64),
                user.id(),
                "c".repeat(64),
                now.minus(Duration.ofHours(2)),
                now.minus(Duration.ofHours(1)),
                now.plus(Duration.ofHours(6))
        );

        sessionRepository.save(session);

        //act
        Optional<Session> result =
                sessionRepository.
                        findValidBySessionHash(
                                session.sessionHash(),
                                now
                );

        //assert
        assertTrue(result.isEmpty());
    }

    @Test
    void updateIdleExpiration_validExtension_persistsNewExpiration()
            throws SQLException {

        // arrange
        User user = userRepository.save(
                new User(
                        null,
                        "alice@example.com",
                        "fake-hash"
                )
        );

        Instant now =
                Instant.parse("2026-09-08T10:00:00Z");

        Session session = new Session(
                "b".repeat(64),
                user.id(),
                "c".repeat(64),
                now,
                now.plus(Duration.ofMinutes(30)),
                now.plus(Duration.ofHours(8))
        );

        sessionRepository.save(session);

        Instant newIdleExpiresAt =
                now.plus(Duration.ofMinutes(45));

        session.extendIdleExpiration(newIdleExpiresAt);

        // act
        sessionRepository.updateIdleExpiration(
                session.sessionHash(),
                session.idleExpiresAt()
        );

        Session found = sessionRepository
                .findValidBySessionHash(
                        session.sessionHash(),
                        now
                ).orElseThrow();

        // assert
        assertEquals(newIdleExpiresAt, found.idleExpiresAt());
        assertEquals(
                session.absoluteExpiresAt(),
                found.absoluteExpiresAt()
        );
    }

    @Test
    void deleteBySessionHash_existingOrAlreadyMissing_isIdempotent()
            throws SQLException {

        // arrange
        User user = userRepository.save(
                new User(
                        null,
                        "alice@example.com",
                        "fake-hash"
                )
        );

        Instant now =
                Instant.parse("2026-09-08T10:00:00Z");

        Session session = new Session(
                "c".repeat(64),
                user.id(),
                "c".repeat(64),
                now,
                now.plus(Duration.ofMinutes(30)),
                now.plus(Duration.ofHours(8))
        );

        sessionRepository.save(session);

        // act
        sessionRepository.deleteBySessionHash(
                session.sessionHash()
        );

        Optional<Session> afterFirstDelete =
                sessionRepository
                        .findValidBySessionHash(
                                session.sessionHash(),
                                now
                        );

        // second delete should still succeed
        sessionRepository.deleteBySessionHash(
                session.sessionHash()
        );

        // assert
        assertTrue(afterFirstDelete.isEmpty());
    }

    @Test
    void updateIdleExpiration_staleUpdate_doesNotMoveExpirationBackward()
            throws SQLException {

        // arrange
        User user = userRepository.save(
                new User(
                        null,
                        "alice@example.com",
                        "fake-hash"
                )
        );

        Instant now = Instant.parse("2026-09-10T10:00:00Z");

        Session session = new Session(
                "d".repeat(64),
                user.id(),
                "c".repeat(64),
                now,
                now.plus(Duration.ofMinutes(30)),   // 10:30
                now.plus(Duration.ofHours(8))       // 18:00
        );

        sessionRepository.save(session);

        Instant newerExpiration =
                now.plus(Duration.ofMinutes(41));   // 10:41

        Instant staleExpiration =
                now.plus(Duration.ofMinutes(40));   // 10:40

        // act
        sessionRepository.updateIdleExpiration(
                session.sessionHash(),
                newerExpiration
        );

        // simulate an older concurrent request writing afterward
        sessionRepository.updateIdleExpiration(
                session.sessionHash(),
                staleExpiration
        );

        Session found = sessionRepository
                .findValidBySessionHash(
                        session.sessionHash(),
                        now
                )
                .orElseThrow();

        // assert
        assertEquals(
                newerExpiration,
                found.idleExpiresAt()
        );
    }
}
