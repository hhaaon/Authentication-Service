package com.hao.auth;

import com.hao.auth.config.ApplicationConfig;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.config.DatabaseConfig;
import com.hao.auth.config.HttpServerConfig;
import com.hao.auth.http.LoginHandler;
import com.hao.auth.http.LogoutHandler;
import com.hao.auth.http.MeHandler;
import com.hao.auth.http.RegisterHandler;
import com.hao.auth.repository.JdbcSessionRepository;
import com.hao.auth.repository.JdbcUserRepository;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.*;
import com.hao.auth.service.*;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.time.Clock;


public class Main {
    public static void main(String[] args) throws IOException {

        //constructs concrete infrastructure
        String dbHost =
                ApplicationConfig.getOrDefault(
                "DB_HOST",
                "127.0.0.1"
                );

        int dbPort =
                ApplicationConfig.getIntOrDefault(
                        "DB_PORT",
                        5433
                );

        String dbName =
            ApplicationConfig.getOrDefault(
                    "DB_NAME",
                    "authentication_service"
            );

        String dbUser =
                ApplicationConfig.getOrDefault(
                        "DB_USER",
                        "postgres"
                );

        String dbPassword =
                ApplicationConfig.getRequired(
                        "DB_PASSWORD"
                );

        var dataSource = DatabaseConfig.createDataSource(
                dbHost,
                dbPort,
                dbName,
                dbUser,
                dbPassword
        );

        UserRepository userRepository =
                new JdbcUserRepository(dataSource);

        SessionRepository sessionRepository =
                new JdbcSessionRepository(dataSource);

        // Each hash keeps one processor busy, so more at once would not be faster.
        PasswordHasher passwordHasher =
                new LimitedPasswordHasher(
                        new Argon2PasswordHasher(),
                        Runtime.getRuntime().availableProcessors()
                );

        SecureTokenGenerator secureTokenGenerator =
                new SecureRandomTokenGenerator();

        SecureTokenHasher secureTokenHasher =
                new Sha256SecureTokenHasher();

        Clock clock = Clock.systemUTC();

        ObjectMapper objectMapper = new ObjectMapper();

        //constructs services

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
                        secureTokenGenerator,
                        secureTokenHasher,
                        clock
                );

        SessionAuthenticator
                sessionAuthenticator =
                    new SessionAuthenticationService(
                            sessionRepository,
                            secureTokenHasher,
                            clock
                    );

        CurrentUserService currentUserService =
                new CurrentUserService(
                        sessionAuthenticator,
                        userRepository
                );

        CsrfVerifier csrfVerifier =
                new CsrfVerifier(secureTokenHasher);

        LogoutService logoutService =
                new LogoutService(
                        sessionRepository,
                        secureTokenHasher
                );

        //constructs handler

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

        //registers routes

        int serverPort =
                ApplicationConfig.getIntOrDefault(
                        "SERVER_PORT",
                        8080
                );

        HttpServer server =
                HttpServerConfig.createServer(serverPort);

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

        //starts server

        server.start();

        System.out.println(
                "Authentication service listening on port "
                        + serverPort
        );


    }
}