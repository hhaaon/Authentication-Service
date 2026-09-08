package com.hao.auth.service;

import com.hao.auth.security.PasswordHasher;

final class FakePasswordHasher implements PasswordHasher {

    @Override
    public String hash(String password) {
        return "hashed:" + password;
    }

    @Override
    public boolean matches(String password, String passwordHash) {
        return ("hashed:" + password).equals(passwordHash);
    }
}
