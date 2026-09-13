package com.hao.auth.http;

public class SessionCookie {

    private SessionCookie() {
    }

    public static String create(String rawSessionId) {
        return  "session="
                + rawSessionId
                + "; HttpOnly; Secure; SameSite=Lax; Path=/";
    }
}
