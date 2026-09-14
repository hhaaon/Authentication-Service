package com.hao.auth.http;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthCookiesTest {

    @Test
    void createSession_validSessionId_returnsSecureCookieValue() {
        String result =
                AuthCookies.createSession("abc123");

        assertEquals(
                "session=abc123; HttpOnly; Secure; SameSite=Lax; Path=/",
                result
        );
    }

    @Test
    void readSession_sessionCookieAmongOtherCookies_returnsSessionId() {
        Optional<String> result =
                AuthCookies.readSession(
                        "theme=dark; session=abc123; language=en"
                );

        assertEquals(
                Optional.of("abc123"),
                result
        );
    }

    @Test
    void readSession_missingSessionCookie_returnsEmpty() {
        Optional<String> result =
                AuthCookies.readSession(
                        "theme=dark; language=en"
                );

        assertTrue(result.isEmpty());
    }

    @Test
    void readSession_nullHeader_returnsEmpty() {
        assertTrue(
                AuthCookies.readSession(null).isEmpty()
        );
    }

    @Test
    void readSession_blankHeader_returnsEmpty() {
        assertTrue(
                AuthCookies.readSession("   ").isEmpty()
        );
    }

    @Test
    void readSession_emptySessionValue_returnsEmpty() {
        assertTrue(
                AuthCookies.readSession("session=").isEmpty()
        );
    }

    @Test
    void clearSession_returnsExpiredSecureSessionCookie() {
        assertEquals(
                "session=; Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/",
                AuthCookies.clearSession()
        );
    }

    @Test
    void createCsrf_validToken_returnsReadableSecureCookie() {
        String result =
                AuthCookies.createCsrf("csrf123");

        assertEquals(
                "csrf=csrf123; Secure; SameSite=Lax; Path=/",
                result
        );
    }

    @Test
    void createCsrf_doesNotUseHttpOnly() {
        String result =
                AuthCookies.createCsrf("csrf123");

        assertFalse(
                result.contains("HttpOnly")
        );
    }

    @Test
    void clearCsrf_returnsExpiredSecureCookie() {
        assertEquals(
                "csrf=; Max-Age=0; Secure; SameSite=Lax; Path=/",
                AuthCookies.clearCsrf()
        );
    }
}