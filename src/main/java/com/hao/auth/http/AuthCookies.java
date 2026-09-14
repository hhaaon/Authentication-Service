package com.hao.auth.http;

import java.util.Optional;

public final class AuthCookies {

    private AuthCookies() {
    }

    public static String createSession(String rawSessionId) {
        return  "session="
                + rawSessionId
                + "; HttpOnly; Secure; SameSite=Lax; Path=/";
    }

    public static Optional<String> readSession(String cookieHeader) {
        if (cookieHeader == null || cookieHeader.isBlank()) {
            return Optional.empty();
        }

        String[] cookies = cookieHeader.split(";");

        for (String cookie : cookies) {
            String trimmed = cookie.trim();

            if (trimmed.startsWith("session=")) {
                String rawSessionId =
                        trimmed.substring("session=".length());

                if (!rawSessionId.isBlank()) {
                    return Optional.of(rawSessionId);
                }
            }
        }

        return Optional.empty();
    }

    public static String clearSession() {
        return "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/";
    }

    public static String createCsrf(String rawCsrfToken) {
        return  "csrf="
                + rawCsrfToken
                + "; Secure; SameSite=Lax; Path=/";
    }

    public static String clearCsrf() {
        return "csrf=; Max-Age=0; Secure; SameSite=Lax; Path=/";
    }

}
