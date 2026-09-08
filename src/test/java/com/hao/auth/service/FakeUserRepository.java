package com.hao.auth.service;

import com.hao.auth.domain.User;
import com.hao.auth.repository.UserRepository;

import java.util.Optional;

final class FakeUserRepository implements UserRepository {

    private User savedUser;
    private User userToFind;
    private String lastLookupEmail;

    void setUserToFind(User user){
        this.userToFind = user;
    }

    @Override
    public User save(User user) {
        this.savedUser = user;

        return new User(
                1L,
                user.email(),
                user.passwordHash()
        );
    }

    @Override
    public Optional<User> findByEmail(String email) {
        this.lastLookupEmail = email;

        if (userToFind == null) {
            return Optional.empty();
        }

        if (userToFind.email().equals(email)) {
            return Optional.of(userToFind);
        }

        return Optional.empty();
    }

    public User savedUser() {
        return savedUser;
    }

    String lastLookupEmail() {
        return lastLookupEmail;
    }
}
