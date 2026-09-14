package com.hao.auth.repository;

import com.hao.auth.domain.User;

import java.util.Optional;

public interface UserRepository {

    User save(User user);

    Optional<User> findByEmail(String email);

    Optional<User> findById(long userId);
}
