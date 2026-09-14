package com.hao.auth.service;

import com.hao.auth.config.DatabaseConfig;
import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import com.hao.auth.repository.JdbcSessionRepository;
import com.hao.auth.repository.JdbcUserRepository;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

public class LoginServiceIntegrationTest {
    private DataSource dataSource;
    private UserRepository userRepository;
    private PasswordHasher passwordHasher;
    private SessionRepository sessionRepository;
    private SecureTokenGenerator secureTokenGenerator;
    private SecureTokenHasher secureTokenHasher;
    private Clock clock;
    private RegistrationService registrationService;
    private LoginService loginService;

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
        passwordHasher = new Argon2PasswordHasher();
        sessionRepository = new JdbcSessionRepository(dataSource);
        secureTokenGenerator = new SecureRandomTokenGenerator();
        secureTokenHasher = new Sha256SecureTokenHasher();
        clock = Clock.systemUTC();

        registrationService =
                new RegistrationService(userRepository, passwordHasher);

        loginService = new LoginService(
                userRepository,
                passwordHasher,
                sessionRepository,
                secureTokenGenerator,
                secureTokenHasher,
                clock
        );
    }

    @Test
    void authenticate_registeredUserWithCorrectPassword_returnsUser() {
        //arrange
        User registered = registrationService.register(
                "alice@example.com",
                "secret123"
        );

        //act
        LoginResult result = loginService.authenticate(
                "    Alice@example.com   ",
                "secret123"
        );

        String sessionHash =
                secureTokenHasher.hash(result.rawSessionId());

        Instant now =
                Instant.parse("2026-09-08T10:00:00Z");

        Session storedSession = sessionRepository
                .findValidBySessionHash(
                        sessionHash,
                        now)
                        .orElseThrow();

        //assert
        assertNotNull(result.user().id());
        assertEquals(registered.id(), result.user().id());
        assertEquals("alice@example.com", result.user().email());
        assertEquals(
                result.user().id(),
                storedSession.userId()
        );
        assertNotEquals(
                result.rawSessionId(),
                storedSession.sessionHash()
        );
    }

}
