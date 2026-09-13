package com.hao.auth.http;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SessionCookieTest {
    @Test
    void create_ValidSessionId_returnsSecureCookieValue() {
        String cookie = SessionCookie.create("abc123");
        assertEquals(
                "session=abc123; HttpOnly; Secure; SameSite=Lax; Path=/",
                cookie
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
}
