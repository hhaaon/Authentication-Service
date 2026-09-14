package com.hao.auth.http;

import java.util.Optional;

public final class SessionCookie {

    private SessionCookie() {
    }

    public static String create(String rawSessionId) {
        return  "session="
                + rawSessionId
                + "; HttpOnly; Secure; SameSite=Lax; Path=/";
    }

    public static Optional<String> read(String cookieHeader) {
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

    public static String clear() {
        return "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/";
    }

}
