package com.hao.auth.service;

import com.hao.auth.security.PasswordHasher;

final class RecordingPasswordHasher implements PasswordHasher {

    private String lastCheckedHash;

    @Override
    public String hash(String password) {
        return "hashed:" + password;
    }

    @Override
    public boolean matches(String password, String passwordHash) {
        lastCheckedHash = passwordHash;
        return ("hashed:" + password).equals(passwordHash);
    }

    String lastCheckedHash() {
        return lastCheckedHash;
    }
}
