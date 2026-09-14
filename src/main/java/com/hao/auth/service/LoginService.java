package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.domain.User;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.repository.UserRepository;
import com.hao.auth.security.PasswordHasher;
import com.hao.auth.security.SecureTokenGenerator;
import com.hao.auth.security.SecureTokenHasher;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

    public class LoginService {
        private final UserRepository userRepository;
        private final PasswordHasher passwordHasher;
        private final String dummyPasswordHash;
        private final SessionRepository sessionRepository;
        private final SecureTokenGenerator secureTokenGenerator;
        private final SecureTokenHasher secureTokenHasher;
        private final Clock clock;
        private static final Duration IDLE_TIMEOUT =
                Duration.ofMinutes(30);
        private static final Duration ABSOLUTE_LIFETIME =
                Duration.ofHours(8);

        public LoginService (
                UserRepository userRepository,
                PasswordHasher passwordHasher,
                SessionRepository sessionRepository,
                SecureTokenGenerator secureTokenGenerator,
                SecureTokenHasher secureTokenHasher,
                Clock clock
        ) {
            this.userRepository = userRepository;
            this.passwordHasher = passwordHasher;
            this.dummyPasswordHash =
                    passwordHasher.hash("dummy-password-for-timing");
            this.sessionRepository = sessionRepository;
            this.secureTokenGenerator = secureTokenGenerator;
            this.secureTokenHasher = secureTokenHasher;
            this.clock = clock;
        }

        public LoginResult authenticate(String email, String password) {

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

            Instant now = clock.instant();

            String rawSessionId = secureTokenGenerator.generate();

            String rawCsrfToken = secureTokenGenerator.generate();

            String sessionHash = secureTokenHasher.hash(rawSessionId);

            String csrfTokenHash = secureTokenHasher.hash(rawCsrfToken);

            Session session = new Session(
                    sessionHash,
                    user.id(),
                    csrfTokenHash,
                    now,
                    now.plus(IDLE_TIMEOUT),
                    now.plus(ABSOLUTE_LIFETIME)
            );

            sessionRepository.save(session);

            return new LoginResult(
                    user,
                    rawSessionId,
                    rawCsrfToken
            );
        }
}
