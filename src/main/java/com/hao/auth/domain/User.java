package com.hao.auth.domain;

public class User {
    private final Long id;
    private final String email;
    private final String passwordHash;

    public User(Long id, String email, String passwordHash) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("email is required");
        }

        if (passwordHash == null || passwordHash.isBlank()) {
            throw new IllegalArgumentException("passwordHash is required");
        }

        this.id = id;
        this.email = email;
        this.passwordHash = passwordHash;
    }

    public Long id(){
        return id;
    }

    public String email() {
        return email;
    }

    public  String passwordHash(){
        return passwordHash;
    }
}
