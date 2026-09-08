package com.hao.auth.service;

import com.hao.auth.domain.User;
import com.hao.auth.security.PasswordHasher;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class LoginServiceTest {
    @Test
    void authenticate_correctCredentials_returnsUser() {
        // arrange
        FakeUserRepository repository = new FakeUserRepository();

        repository.setUserToFind(
                new User(
                        1L,
                        "alice@example.com",
                        "hashed:secret123"
                )
        );
        PasswordHasher hasher = new RecordingPasswordHasher();
        LoginService loginService = new LoginService(repository, hasher);
        // act
        User result = loginService.authenticate(
                "    Alice@example.com     ",
                "secret123");
        // assert
        assertEquals("alice@example.com", result.email());
        assertEquals("hashed:secret123", result.passwordHash());
    }

    @Test
    void authenticate_wrongPassword_throwsInvalidCredentialsException() {
        //arrange
        FakeUserRepository repository = new FakeUserRepository();

        repository.setUserToFind(
                new User(
                        1L,
                        "alice@example.com",
                        "hashed:secret123"
                )
        );
        PasswordHasher hasher = new RecordingPasswordHasher();
        LoginService loginService = new LoginService(repository, hasher);

        //act + assert
        assertThrows(InvalidCredentialsException.class, () -> {
            loginService.authenticate("     Alice@example.com", "randompassword");
        });
    }

    @Test
    void authenticate_unknownEmail_performsDummyVerificationAndThrowsInvalidCredentialsException() {
        //arrange
        FakeUserRepository repository = new FakeUserRepository();

        RecordingPasswordHasher hasher = new RecordingPasswordHasher();
        LoginService service = new LoginService(repository, hasher);

        //act + assert
        assertThrows(InvalidCredentialsException.class, () -> {
            service.authenticate("nobody@example.com", "secret123");
        });

        assertEquals("hashed:dummy-password-for-timing", hasher.lastCheckedHash());
    }
}
