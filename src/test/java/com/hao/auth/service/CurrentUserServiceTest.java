package com.hao.auth.service;

import com.hao.auth.domain.User;
import com.hao.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CurrentUserServiceTest {

    @Test
    void getCurrentUser_validSession_returnsSafeCurrentUser() {
        // arrange
        FakeSessionAuthenticator sessionAuthenticator =
                new FakeSessionAuthenticator();

        sessionAuthenticator.setUserId(1L);

        FakeUserRepository userRepository =
                new FakeUserRepository();

        userRepository.setUserToFind(
                new User(
                        1L,
                        "alice@example.com",
                        "hashed-password"
                )
        );

        CurrentUserService service =
                new CurrentUserService(
                        sessionAuthenticator,
                        userRepository
                );

        // act
        CurrentUser result =
                service.getCurrentUser(
                        "raw-session-id"
                );

        // assert
        assertEquals(1L, result.id());

        assertEquals(
                "alice@example.com",
                result.email()
        );
    }

    @Test
    void getCurrentUser_userNoLongerExists_throwsUnauthenticatedException() {
        // arrange
        FakeSessionAuthenticator sessionAuthenticator =
                new FakeSessionAuthenticator();

        sessionAuthenticator.setUserId(1L);

        FakeUserRepository userRepository =
                new FakeUserRepository();

        CurrentUserService service =
                new CurrentUserService(
                        sessionAuthenticator,
                        userRepository
                );

        // act + assert
        assertThrows(
                UnauthenticatedException.class,
                () -> service.getCurrentUser(
                        "raw-session-id"
                )
        );
    }

    private static final class FakeSessionAuthenticator
            implements SessionAuthenticator {

        private long userId;

        void setUserId(long userId) {
            this.userId = userId;
        }

        @Override
        public AuthenticatedSession authenticate(
                String rawSessionId
        ) {
            return new AuthenticatedSession(
                    userId,
                    "hashed:csrf-token"
            );
        }
    }

    private static final class FakeUserRepository
            implements UserRepository {

        private User userToFind;

        void setUserToFind(User user) {
            this.userToFind = user;
        }

        @Override
        public User save(User user) {
            return user;
        }

        @Override
        public Optional<User> findByEmail(
                String email
        ) {
            return Optional.empty();
        }

        @Override
        public Optional<User> findById(
                long userId
        ) {
            if (userToFind == null) {
                return Optional.empty();
            }

            if (!userToFind.id().equals(userId)) {
                return Optional.empty();
            }

            return Optional.of(userToFind);
        }
    }
}