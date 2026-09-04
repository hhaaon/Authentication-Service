package com.hao.auth.service;

import com.hao.auth.domain.User;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.PasswordHasher;

import java.util.Locale;

public class RegistrationService {

    private final UserRepository userRepository;
    private final PasswordHasher passwordHasher;

    public RegistrationService(
            UserRepository userRepository,
            PasswordHasher passwordHasher
    ) {
        this.userRepository = userRepository;
        this.passwordHasher = passwordHasher;
    }

    public User register(String email, String password) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("email is required");
        }

        if (password == null || password.isBlank()) {
            throw new IllegalArgumentException("password is required");
        }

        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        String passwordHash = passwordHasher.hash(password);

        return userRepository.save(
                new User(null, normalizedEmail, passwordHash)
        );
    }
}
