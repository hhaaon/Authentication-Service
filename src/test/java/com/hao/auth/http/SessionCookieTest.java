package com.hao.auth.http;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SessionCookieTest {

    @Test
    void create_validSessionId_returnsSecureCookieValue() {
        String result =
                SessionCookie.create("abc123");

        assertEquals(
                "session=abc123; HttpOnly; Secure; SameSite=Lax; Path=/",
                result
        );
    }

    @Test
    void read_sessionCookieAmongOtherCookies_returnsSessionId() {
        Optional<String> result =
                SessionCookie.read(
                        "theme=dark; session=abc123; language=en"
                );

        assertEquals(
                Optional.of("abc123"),
                result
        );
    }

    @Test
    void read_missingSessionCookie_returnsEmpty() {
        Optional<String> result =
                SessionCookie.read(
                        "theme=dark; language=en"
                );

        assertTrue(result.isEmpty());
    }

    @Test
    void read_nullHeader_returnsEmpty() {
        assertTrue(
                SessionCookie.read(null).isEmpty()
        );
    }

    @Test
    void read_blankHeader_returnsEmpty() {
        assertTrue(
                SessionCookie.read("   ").isEmpty()
        );
    }

    @Test
    void read_emptySessionValue_returnsEmpty() {
        assertTrue(
                SessionCookie.read("session=").isEmpty()
        );
    }

    @Test
    void clear_returnsExpiredSecureSessionCookie() {
        assertEquals(
                "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/",
                SessionCookie.clear()
        );
    }
}