package com.hao.auth.http;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.config.ApplicationConfig;
import com.hao.auth.config.DatabaseConfig;
import com.hao.auth.repository.JdbcSessionRepository;
import com.hao.auth.repository.JdbcUserRepository;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.Argon2PasswordHasher;
import com.hao.auth.security.PasswordHasher;
import com.hao.auth.security.SecureRandomTokenGenerator;
import com.hao.auth.security.SecureTokenGenerator;
import com.hao.auth.security.SecureTokenHasher;
import com.hao.auth.security.Sha256SecureTokenHasher;
import com.hao.auth.service.CsrfVerifier;
import com.hao.auth.service.CurrentUserService;
import com.hao.auth.service.LoginService;
import com.hao.auth.service.LogoutService;
import com.hao.auth.service.RegistrationService;
import com.hao.auth.service.SessionAuthenticationService;
import com.hao.auth.service.SessionAuthenticator;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthenticationHttpIntegrationTest {

    private HttpServer server;
    private ExecutorService executor;
    private HttpClient httpClient;
    private ObjectMapper objectMapper;
    private DataSource dataSource;
    private int port;

    @BeforeEach
    void setUp() throws Exception {
        String dbPassword =
                ApplicationConfig.getRequired(
                        "DB_PASSWORD"
                );

        dataSource =
                DatabaseConfig.createDataSource(
                        "127.0.0.1",
                        5433,
                        "authentication_service_test",
                        "postgres",
                        dbPassword
                );

        clearDatabase();

        UserRepository userRepository =
                new JdbcUserRepository(
                        dataSource
                );

        SessionRepository sessionRepository =
                new JdbcSessionRepository(
                        dataSource
                );

        PasswordHasher passwordHasher =
                new Argon2PasswordHasher();

        SecureTokenGenerator tokenGenerator =
                new SecureRandomTokenGenerator();

        SecureTokenHasher tokenHasher =
                new Sha256SecureTokenHasher();

        Clock clock =
                Clock.systemUTC();

        objectMapper =
                new ObjectMapper();

        RegistrationService registrationService =
                new RegistrationService(
                        userRepository,
                        passwordHasher
                );

        LoginService loginService =
                new LoginService(
                        userRepository,
                        passwordHasher,
                        sessionRepository,
                        tokenGenerator,
                        tokenHasher,
                        clock
                );

        SessionAuthenticator sessionAuthenticator =
                new SessionAuthenticationService(
                        sessionRepository,
                        tokenHasher,
                        clock
                );

        CurrentUserService currentUserService =
                new CurrentUserService(
                        sessionAuthenticator,
                        userRepository
                );

        CsrfVerifier csrfVerifier =
                new CsrfVerifier(
                        tokenHasher
                );

        LogoutService logoutService =
                new LogoutService(
                        sessionRepository,
                        tokenHasher
                );

        RegisterHandler registerHandler =
                new RegisterHandler(
                        objectMapper,
                        registrationService
                );

        LoginHandler loginHandler =
                new LoginHandler(
                        objectMapper,
                        loginService
                );

        MeHandler meHandler =
                new MeHandler(
                        currentUserService,
                        objectMapper
                );

        LogoutHandler logoutHandler =
                new LogoutHandler(
                        sessionAuthenticator,
                        csrfVerifier,
                        logoutService
                );

        server =
                HttpServer.create(
                        new InetSocketAddress(0),
                        0
                );

        server.createContext(
                "/register",
                registerHandler
        );

        server.createContext(
                "/login",
                loginHandler
        );

        server.createContext(
                "/me",
                meHandler
        );

        server.createContext(
                "/logout",
                logoutHandler
        );

        executor =
                Executors.newVirtualThreadPerTaskExecutor();

        server.setExecutor(
                executor
        );

        server.start();

        port =
                server.getAddress()
                        .getPort();

        httpClient =
                HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }

        if (executor != null) {
            executor.close();
        }
    }

    @Test
    void fullAuthenticationLifecycle() throws Exception {
        String email =
                "e2e@example.com";

        String password =
                "test-password-123";

        // -------------------------------------------------
        // 1. Register
        // -------------------------------------------------

        String registerJson =
                objectMapper.writeValueAsString(
                        new RegisterRequest(
                                email,
                                password
                        )
                );

        HttpRequest registerRequest =
                HttpRequest.newBuilder()
                        .uri(uri("/register"))
                        .header(
                                "Content-Type",
                                "application/json"
                        )
                        .POST(
                                HttpRequest.BodyPublishers.ofString(
                                        registerJson,
                                        StandardCharsets.UTF_8
                                )
                        )
                        .build();

        HttpResponse<String> registerResponse =
                httpClient.send(
                        registerRequest,
                        HttpResponse.BodyHandlers.ofString()
                );

        assertEquals(
                201,
                registerResponse.statusCode()
        );

        // -------------------------------------------------
        // 2. Login
        // -------------------------------------------------

        String loginJson =
                objectMapper.writeValueAsString(
                        new LoginRequest(
                                email,
                                password
                        )
                );

        HttpRequest loginRequest =
                HttpRequest.newBuilder()
                        .uri(uri("/login"))
                        .header(
                                "Content-Type",
                                "application/json"
                        )
                        .POST(
                                HttpRequest.BodyPublishers.ofString(
                                        loginJson,
                                        StandardCharsets.UTF_8
                                )
                        )
                        .build();

        HttpResponse<String> loginResponse =
                httpClient.send(
                        loginRequest,
                        HttpResponse.BodyHandlers.ofString()
                );

        assertEquals(
                200,
                loginResponse.statusCode()
        );

        List<String> setCookies =
                loginResponse.headers()
                        .allValues("Set-Cookie");

        assertEquals(
                2,
                setCookies.size()
        );

        String rawSessionId =
                extractCookieValue(
                        setCookies,
                        "session"
                );

        String rawCsrfToken =
                extractCookieValue(
                        setCookies,
                        "csrf"
                );

        assertFalse(
                rawSessionId.isBlank()
        );

        assertFalse(
                rawCsrfToken.isBlank()
        );

        assertNotEquals(
                rawSessionId,
                rawCsrfToken
        );

        // -------------------------------------------------
        // 3. GET /me with valid session
        // -------------------------------------------------

        HttpRequest meRequest =
                HttpRequest.newBuilder()
                        .uri(uri("/me"))
                        .header(
                                "Cookie",
                                "session=" + rawSessionId
                        )
                        .GET()
                        .build();

        HttpResponse<String> meResponse =
                httpClient.send(
                        meRequest,
                        HttpResponse.BodyHandlers.ofString()
                );

        assertEquals(
                200,
                meResponse.statusCode()
        );

        JsonNode meJson =
                objectMapper.readTree(
                        meResponse.body()
                );

        assertEquals(
                email,
                meJson.get("email").asText()
        );

        assertTrue(
                meJson.get("id").asLong() > 0
        );

        // -------------------------------------------------
        // 4. Logout with valid session + valid CSRF
        // -------------------------------------------------

        HttpRequest logoutRequest =
                HttpRequest.newBuilder()
                        .uri(uri("/logout"))
                        .header(
                                "Cookie",
                                "session=" + rawSessionId
                        )
                        .header(
                                "X-CSRF-Token",
                                rawCsrfToken
                        )
                        .POST(
                                HttpRequest.BodyPublishers.noBody()
                        )
                        .build();

        HttpResponse<String> logoutResponse =
                httpClient.send(
                        logoutRequest,
                        HttpResponse.BodyHandlers.ofString()
                );

        assertEquals(
                204,
                logoutResponse.statusCode()
        );

        List<String> clearedCookies =
                logoutResponse.headers()
                        .allValues("Set-Cookie");

        assertEquals(
                2,
                clearedCookies.size()
        );

        assertTrue(
                clearedCookies.stream()
                        .anyMatch(
                                cookie ->
                                        cookie.startsWith(
                                                "session=;"
                                        )
                        )
        );

        assertTrue(
                clearedCookies.stream()
                        .anyMatch(
                                cookie ->
                                        cookie.startsWith(
                                                "csrf=;"
                                        )
                        )
        );

        // -------------------------------------------------
        // 5. Old session must now be useless
        // -------------------------------------------------

        HttpRequest oldSessionRequest =
                HttpRequest.newBuilder()
                        .uri(uri("/me"))
                        .header(
                                "Cookie",
                                "session=" + rawSessionId
                        )
                        .GET()
                        .build();

        HttpResponse<String> oldSessionResponse =
                httpClient.send(
                        oldSessionRequest,
                        HttpResponse.BodyHandlers.ofString()
                );

        assertEquals(
                401,
                oldSessionResponse.statusCode()
        );
    }

    private URI uri(
            String path
    ) {
        return URI.create(
                "http://localhost:"
                        + port
                        + path
        );
    }

    private String extractCookieValue(
            List<String> setCookies,
            String cookieName
    ) {
        String prefix =
                cookieName + "=";

        return setCookies.stream()
                .filter(
                        cookie ->
                                cookie.startsWith(
                                        prefix
                                )
                )
                .map(
                        cookie ->
                                cookie.substring(
                                        prefix.length(),
                                        cookie.indexOf(';')
                                )
                )
                .findFirst()
                .orElseThrow(
                        () ->
                                new AssertionError(
                                        "Missing cookie: "
                                                + cookieName
                                )
                );
    }

    private void clearDatabase()
            throws Exception {

        try (
                Connection connection =
                        dataSource.getConnection();

                Statement statement =
                        connection.createStatement()
        ) {
            statement.executeUpdate(
                    "DELETE FROM sessions"
            );

            statement.executeUpdate(
                    "DELETE FROM users"
            );
        }
    }
}