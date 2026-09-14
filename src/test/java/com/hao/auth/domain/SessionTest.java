package com.hao.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class SessionTest {

    @Test
    void shouldExtendIdleExpirationWithinAbsoluteLifetime() {
        //arrange
        Instant createdAt = Instant.parse("2026-09-03T10:00:00Z");
        Instant idleExpiresAt = Instant.parse("2026-09-03T10:30:00Z");
        Instant newIdleExpiresAt = Instant.parse("2026-09-03T10:45:00Z");
        Instant absoluteExpiresAt = Instant.parse("2026-09-03T18:00:00Z");

        Session session = new Session(
                "abc123",
                1L,
                "c".repeat(64),
                createdAt,
                idleExpiresAt,
                absoluteExpiresAt
        );

        //act
        session.extendIdleExpiration(newIdleExpiresAt);

        //assert
        assertEquals(newIdleExpiresAt, session.idleExpiresAt());
    }

    @Test
    void constructor_createdAtIsAfterIdleExpiresAt_throwsException() {
        //arrange
        Instant createdAt = Instant.parse("2026-09-03T10:35:00Z");
        Instant idleExpiresAt = Instant.parse("2026-09-03T10:30:00Z");
        Instant absoluteExpiresAt = Instant.parse("2026-09-03T18:00:00Z");

        //assert
        assertThrows(IllegalArgumentException.class, () -> {
            new Session(
                    "abc123",
                    1L,
                    null,
                    createdAt,
                    idleExpiresAt,
                    absoluteExpiresAt
            );
        });
    }

    @Test
    void constructor_idleExpiresAtIsAfterAbsoluteExpiresAt_throwsException() {
        //arrange
        Instant createdAt = Instant.parse("2026-09-03T10:00:00Z");
        Instant idleExpiresAt = Instant.parse("2026-09-03T18:30:00Z");
        Instant absoluteExpiresAt = Instant.parse("2026-09-03T18:00:00Z");

        //assert
        assertThrows(IllegalArgumentException.class, () -> {
            new Session(
                    "abc123",
                    1L,
                    null,
                    createdAt,
                    idleExpiresAt,
                    absoluteExpiresAt
            );
        });
    }

    @Test
    void extendIdleExpiration_newIdleExpiresAtIsBeforeCurrentIdleExpiresAt_throwsException() {
        //arrange
        Instant createdAt = Instant.parse("2026-09-03T10:00:00Z");
        Instant idleExpiresAt = Instant.parse("2026-09-03T10:30:00Z");
        Instant newIdleExpiresAt = Instant.parse("2026-09-03T10:20:00Z");
        Instant absoluteExpiresAt = Instant.parse("2026-09-03T18:00:00Z");

        Session session = new Session(
                "abc123",
                1L,
                "c".repeat(64),
                createdAt,
                idleExpiresAt,
                absoluteExpiresAt
        );

        //assert
        assertThrows(IllegalArgumentException.class, () -> {
            session.extendIdleExpiration(newIdleExpiresAt);
        });
    }

    @Test
    void extendIdleExpiration_newIdleExpiresAtIsAfterAbsoluteExpiresAt_throwsException() {
        //arrange
        Instant createdAt = Instant.parse("2026-09-03T10:00:00Z");
        Instant idleExpiresAt = Instant.parse("2026-09-03T10:30:00Z");
        Instant newIdleExpiresAt = Instant.parse("2026-09-03T18:30:00Z");
        Instant absoluteExpiresAt = Instant.parse("2026-09-03T18:00:00Z");

        Session session = new Session(
                "abc123",
                1L,
                "c".repeat(64),
                createdAt,
                idleExpiresAt,
                absoluteExpiresAt
        );

        //assert
        assertThrows(IllegalArgumentException.class, () -> {
            session.extendIdleExpiration(newIdleExpiresAt);
        });
    }

    @Test
    void constructor_nullCsrfTokenHash_throwsException() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new Session(
                        "a".repeat(64),
                        1L,
                        null,
                        Instant.parse("2026-09-08T10:00:00Z"),
                        Instant.parse("2026-09-08T10:30:00Z"),
                        Instant.parse("2026-09-08T18:00:00Z")
                )
        );
    }

    @Test
    void constructor_blankCsrfTokenHash_throwsException() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new Session(
                        "a".repeat(64),
                        1L,
                        "   ",
                        Instant.parse("2026-09-08T10:00:00Z"),
                        Instant.parse("2026-09-08T10:30:00Z"),
                        Instant.parse("2026-09-08T18:00:00Z")
                )
        );
    }
}
