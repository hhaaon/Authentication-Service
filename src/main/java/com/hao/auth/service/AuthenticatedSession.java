package com.hao.auth.service;

public record AuthenticatedSession(
        long userId,
        String csrfTokenHash
) {
}
