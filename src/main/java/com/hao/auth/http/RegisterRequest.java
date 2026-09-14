package com.hao.auth.http;

public record RegisterRequest(
        String email,
        String password
) {}
