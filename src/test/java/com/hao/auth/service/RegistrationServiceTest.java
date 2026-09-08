package com.hao.auth.service;

import com.hao.auth.domain.User;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.PasswordHasher;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;



public class RegistrationServiceTest {
    @Test
    public void register_validInput_normalizesEmailHashesPasswordAndSavesUser() {
        //arrange
        String email = "  Alice@Example.com  ";
        String password = "secret123";

        FakePasswordHasher passwordHasher = new FakePasswordHasher();
        FakeUserRepository userRepository = new FakeUserRepository();

        RegistrationService registrationService =
                new RegistrationService(userRepository,passwordHasher);

        //act
        User result = registrationService.register(email, password);

        //assert
        assertEquals("alice@example.com", userRepository.savedUser().email());
        assertEquals("hashed:secret123", userRepository.savedUser().passwordHash());

        assertEquals(1L, result.id());
        assertEquals("alice@example.com", result.email());
    }
}
