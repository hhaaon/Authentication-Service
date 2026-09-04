package com.hao.auth.service;

import com.hao.auth.security.Argon2PasswordHasher;
import com.hao.auth.security.PasswordHasher;
import com.sun.source.tree.AssertTree;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class Argon2PasswordHasherTest {

    @Test
    void hash_password_doesNotReturnPlaintext(){
        //arrange
        PasswordHasher hasher = new Argon2PasswordHasher();
        String password = "secret123";

        //act
        String passwordHash = hasher.hash(password);

        //assert
        assertNotEquals(password, passwordHash);
    }

    @Test
    void matches_correctPassword_returnsTrue() {
        // arrange
        PasswordHasher hasher = new Argon2PasswordHasher();
        String password = "secret123";

        // act
        String passwordHash = hasher.hash(password);

        // assert
        assertTrue(hasher.matches(password, passwordHash));
    }

    @Test
    void matches_wrongPassword_returnsFalse() {
        // arrange
        PasswordHasher hasher = new Argon2PasswordHasher();
        String password = "secret123";
        String wrongPassword = "notasecret123";

        // act
        String passwordHash = hasher.hash(password);

        // assert
        assertFalse(hasher.matches(wrongPassword, passwordHash));
    }
}
