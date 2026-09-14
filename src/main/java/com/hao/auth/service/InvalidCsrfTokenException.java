package com.hao.auth.service;

public final class InvalidCsrfTokenException extends RuntimeException {
    public InvalidCsrfTokenException() {
        super("Invalid CSRF token");
    }
}
