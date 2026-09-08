package com.hao.auth.service;

import com.hao.auth.domain.User;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.PasswordHasher;
import com.hao.auth.service.InvalidCredentialsException;

import java.util.Locale;
import java.util.Optional;

    public class LoginService {
        private final UserRepository userRepository;
        private final PasswordHasher passwordHasher;
        private final String dummyPasswordHash;

        public LoginService (
                UserRepository userRepository,
                PasswordHasher passwordHasher
        ) {
            this.userRepository = userRepository;
            this.passwordHasher = passwordHasher;
            this.dummyPasswordHash =
                    passwordHasher.hash("dummy-password-for-timing");
        }

        public User authenticate(String email, String password) {

            if (email == null || email.isBlank()) {
                throw new IllegalArgumentException("email is required");
            }

            if (password == null || password.isBlank()) {
                throw new IllegalArgumentException("password is required");
            }

            String normalizedEmail =
                    email.trim().toLowerCase(Locale.ROOT);

            Optional<User> found =
                    userRepository.findByEmail(normalizedEmail);

            if (found.isEmpty()) {
                passwordHasher.matches(password, dummyPasswordHash);
                throw new InvalidCredentialsException();
            }

            User user = found.get();

            boolean correctPassword =
                    passwordHasher.matches(
                            password,
                            user.passwordHash()
                    );

            if (!correctPassword) {
                throw new InvalidCredentialsException();
            }

            return user;
        }
}
