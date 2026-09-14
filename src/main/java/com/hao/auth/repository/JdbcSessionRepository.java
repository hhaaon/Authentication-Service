package com.hao.auth.repository;

import com.hao.auth.domain.Session;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

public class JdbcSessionRepository implements SessionRepository{
    private DataSource dataSource;

    public JdbcSessionRepository(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public Session save(Session session) {
        String sql = """
                INSERT INTO sessions (
                    session_hash,
                    user_id,
                    csrf_token_hash,
                    created_at,
                    idle_expires_at,
                    absolute_expires_at
                )
                VALUES(?, ?, ?, ?, ?, ?);
                """;
        try (
                Connection connection = dataSource.getConnection();
                PreparedStatement statement =
                        connection.prepareStatement(sql)
        ){
           statement.setString(1, session.sessionHash());
           statement.setLong(2, session.userId());
           statement.setString(3, session.csrfTokenHash());

           statement.setObject(
                   4,
                   session.createdAt().atOffset(ZoneOffset.UTC)
           );
           statement.setObject(
                   5,
                   session.idleExpiresAt().atOffset(ZoneOffset.UTC)
           );
           statement.setObject(
                   6,
                   session.absoluteExpiresAt().atOffset(ZoneOffset.UTC)
           );

           statement.executeUpdate();

           return session;
        }
        catch (SQLException e) {
            throw  new RuntimeException("Failed to save session", e);
        }
    }

    @Override
    public Optional<Session> findValidBySessionHash(
            String sessionHash,
            Instant now
            ) {
        String sql = """
                SELECT
                    session_hash,
                    user_id,
                    csrf_token_hash,
                    created_at,
                    idle_expires_at,
                    absolute_expires_at
                FROM sessions
                WHERE session_hash = ?
                    AND idle_expires_at > ?
                    AND absolute_expires_at > ?;
                """;

        try (
                Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(sql);
                ){
            statement.setString(1, sessionHash);

            statement.setObject(
                    2,
                    now.atOffset(ZoneOffset.UTC)
            );

            statement.setObject(
                    3,
                    now.atOffset(ZoneOffset.UTC)
            );

            try (ResultSet resultSet = statement.executeQuery()){
                if (!resultSet.next()) {
                    return Optional.empty();
                }

                String storedSessionHash =
                        resultSet.getString("session_hash");
                Long userId =
                        resultSet.getLong("user_id");
                String csrfTokenHash =
                        resultSet.getString("csrf_token_hash");
                OffsetDateTime createdAt =
                        resultSet.getObject("created_at", OffsetDateTime.class);
                OffsetDateTime idleExpiresAt =
                        resultSet.getObject("idle_expires_at", OffsetDateTime.class);
                OffsetDateTime absoluteExpiresAt =
                        resultSet.getObject("absolute_expires_at", OffsetDateTime.class);
                return Optional.of(
                        new Session(
                                storedSessionHash,
                                userId,
                                csrfTokenHash,
                                createdAt.toInstant(),
                                idleExpiresAt.toInstant(),
                                absoluteExpiresAt.toInstant()
                        )
                );
            }
        } catch (SQLException e) {
            throw new RuntimeException("Failed to find session", e);
        }
    }

    @Override
    public void updateIdleExpiration(
            String sessionHash,
            Instant newIdleExpiresAt
    ) {
        String sql = """
                UPDATE sessions
                SET idle_expires_at = 
                    GREATEST(idle_expires_at, ?)
                WHERE session_hash = ?;
                """;

        try (
                Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(sql);
                ){
            statement.setObject(
                    1,
                    newIdleExpiresAt.atOffset(ZoneOffset.UTC)
            );
            statement.setString(2, sessionHash);
            int affectedRows = statement.executeUpdate();

            if (affectedRows != 1) {
                throw new RuntimeException(
                        "Expected to update exactly one session, but updated "
                            + affectedRows
                );
            }
        }
        catch (SQLException e) {
            throw new RuntimeException(
                    "Failed to update idle expiration",
                    e
            );
        }
    }

    @Override
    public void deleteBySessionHash(String sessionHash) {
        String sql = """
                DELETE FROM sessions
                WHERE session_hash = ?;
                """;

        try (
                Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(sql)
                ){
            statement.setString(1, sessionHash);

            statement.executeUpdate();

        } catch (SQLException e) {
            throw new RuntimeException(
                    "Failed to delete session",
                    e
            );
        }
    }
}
