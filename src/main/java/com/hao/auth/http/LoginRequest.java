package com.hao.auth.http;

public record LoginRequest(
        String email,
        String password
) {
}
