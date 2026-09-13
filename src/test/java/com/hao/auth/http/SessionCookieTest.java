package com.hao.auth.http;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class SessionCookieTest {
    @Test
    void create_ValidSessionId_returnsSecureCookieValue() {
        String cookie = SessionCookie.create("abc123");
        assertEquals(
                "session=abc123; HttpOnly; Secure; SameSite=Lax; Path=/",
                cookie
        );
    }
}
