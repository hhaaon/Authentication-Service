package com.hao.auth.repository;

import com.hao.auth.domain.User;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

public final class JdbcUserRepository implements UserRepository {
    private final DataSource dataSource;

    public JdbcUserRepository(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public Optional<User> findByEmail(String email) {
        String sql = """
                SELECT id, email, password_hash
                FROM users
                WHERE email = ?
                """;

        try (
            Connection connection = dataSource.getConnection();
            PreparedStatement statement = connection.prepareStatement(sql);
        ) {
            statement.setString(1, email);

            try (ResultSet resultSet = statement.executeQuery()){
                if (!resultSet.next()){
                    return Optional.empty();
                }

                return Optional.of( new User(
                        resultSet.getLong("id"),
                        resultSet.getString("email"),
                        resultSet.getString("password_hash")
                        )
                );
            }
        } catch (SQLException e) {
            throw new RuntimeException("Failed to find user by email", e);
        }
    }

    @Override
    public Optional<User> findById(long userId) {
        String sql = """
                SELECT id, email, password_hash
                FROM users
                WHERE id = ?
                """;

        try (
                Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(sql);
        ) {
            statement.setLong(1, userId);

            try (ResultSet resultSet = statement.executeQuery()){
                if (!resultSet.next()){
                    return Optional.empty();
                }

                return Optional.of( new User(
                                resultSet.getLong("id"),
                                resultSet.getString("email"),
                                resultSet.getString("password_hash")
                        )
                );
            }
        } catch (SQLException e) {
            throw new RuntimeException("Failed to find user by id", e);
        }
    }

    @Override
    public User save(User user) {
        String sql = """
                INSERT INTO users (email, password_hash)
                VALUES (?, ?)
                RETURNING id;
                """;
        try (
                Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(sql);
                ) {
            statement.setString(1, user.email());
            statement.setString(2, user.passwordHash());

            try (ResultSet resultSet = statement.executeQuery()){
                if (!resultSet.next()) {
                    throw new RuntimeException("Unable to save and get user id");
                }

                Long id = resultSet.getLong("id");

                return new User(id, user.email(), user.passwordHash());
            }

        } catch (SQLException e) {
            if ("23505".equals(e.getSQLState())) {
                throw new DuplicateEmailException(user.email(), e);
            }
            throw new RuntimeException("Failed to save user", e);
        }
    }
}
