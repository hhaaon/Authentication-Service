package com.hao.auth.service;

import com.hao.auth.domain.User;
import com.hao.auth.repository.UserRepository;

public final class CurrentUserService {
    private final SessionAuthenticator
            sessionAuthenticator;
    private final UserRepository userRepository;

    public CurrentUserService(
            SessionAuthenticator
                    sessionAuthenticator,
            UserRepository userRepository
    ) {
        this.sessionAuthenticator = sessionAuthenticator;
        this.userRepository =
                userRepository;
    }

    public CurrentUser getCurrentUser(String rawSessionId) {
        AuthenticatedSession authenticated=
                sessionAuthenticator.authenticate(rawSessionId);

        long userId = authenticated.userId();

        User user = userRepository
                .findById(userId)
                .orElseThrow(UnauthenticatedException::new);

        return new CurrentUser(
                user.id(),
                user.email()
        );
    }
}
