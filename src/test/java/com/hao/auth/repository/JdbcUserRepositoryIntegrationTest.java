package com.hao.auth.repository;

import com.hao.auth.config.DatabaseConfig;
import com.hao.auth.domain.User;
import com.hao.auth.support.PostgresIntegrationTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class JdbcUserRepositoryIntegrationTest
        extends PostgresIntegrationTestSupport {

    private DataSource dataSource;
    private UserRepository repository;

    @BeforeEach
    void setUp() throws SQLException {

        dataSource = createDataSource();

        resetDatabase(dataSource);

        repository = new JdbcUserRepository(dataSource);
    }

    @Test
    void saveThenFindByEmail_returnsPersistedUser() {
        // arrange
        User user = new User(
                null,
                "integration-test@example.com",
                "fake-password-hash"
        );

        // act
        User saved = repository.save(user);
        Optional<User> found =
                repository.findByEmail("integration-test@example.com");

        // assert
        assertNotNull(saved.id());
        assertTrue(found.isPresent());
        assertEquals(saved.id(), found.get().id());
        assertEquals(saved.email(), found.get().email());
        assertEquals(saved.passwordHash(), found.get().passwordHash());
    }

    @Test void save_duplicatedEmail_throwsDuplicatedEmailException() {
        //arrange
        User first = new User(
                null,
                "duplicated@example.com",
                "hash-1"
        );

        User second = new User(
                null,
                "duplicated@example.com",
                "hash-2"
        );

        repository.save(first);

        //act + assert
        assertThrows(
                DuplicateEmailException.class,
                () -> repository.save(second)
        );
    }

    @Test
    void findById_existingUser_returnsUser() {
        // arrange
        User saved = repository.save(
                new User(
                        null,
                        "integration-test@example.com",
                        "fake-password-hash"
                )
        );

        // act
        User found = repository
                .findById(saved.id())
                .orElseThrow();

        // assert
        assertEquals(saved.id(), found.id());
        assertEquals(saved.email(), found.email());
        assertEquals(saved.passwordHash(), found.passwordHash());
    }
}