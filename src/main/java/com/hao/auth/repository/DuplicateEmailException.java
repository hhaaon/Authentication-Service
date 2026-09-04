package com.hao.auth.repository;

public final class DuplicateEmailException extends RuntimeException {

    public DuplicateEmailException(String email, Throwable cause) {
        super("Email already exists: " + email, cause);
    }
}
