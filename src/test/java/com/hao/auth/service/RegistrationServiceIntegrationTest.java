package com.hao.auth.service;

import com.hao.auth.config.DatabaseConfig;
import com.hao.auth.domain.User;
import com.hao.auth.repository.JdbcUserRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.Argon2PasswordHasher;
import com.hao.auth.security.PasswordHasher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.*;

public class RegistrationServiceIntegrationTest {
    private DataSource dataSource;
    private UserRepository userRepository;
    private PasswordHasher passwordHasher;
    private RegistrationService registrationService;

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
                Statement statement = connection.createStatement();
                ){
            statement.execute(sql);
        }

        userRepository = new JdbcUserRepository(dataSource);
        passwordHasher = new Argon2PasswordHasher();

        registrationService =
                new RegistrationService(userRepository, passwordHasher);
    }

    @Test
    void register_validInput_persistsNormalizedEmailAndRealPasswordHash() {
        //arrange
        String rawEmail = "    Alice@example.com   ";
        String password = "secret123";

        //act
        User registered =
                registrationService.register(rawEmail, password);

        User stored =
                userRepository.findByEmail("alice@example.com").orElseThrow();

        //assert
        assertNotNull(registered.id());

        assertEquals(registered.id(), stored.id());
        assertEquals("alice@example.com", stored.email());

        assertNotEquals(password, stored.passwordHash());

        assertTrue(
                passwordHasher.matches(password, stored.passwordHash())
        );
    }
}
