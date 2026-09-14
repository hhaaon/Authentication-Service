package com.hao.auth.http;

import com.hao.auth.service.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.util.Optional;

public class LogoutHandler implements HttpHandler {

    private final SessionAuthenticator sessionAuthenticator;
    private final CsrfVerifier csrfVerifier;
    private final LogoutService logoutService;

    public LogoutHandler (
            SessionAuthenticator sessionAuthenticator,
            CsrfVerifier csrfVerifier,
            LogoutService logoutService
    ) {
        this.sessionAuthenticator =
                sessionAuthenticator;
        this.csrfVerifier = csrfVerifier;
        this.logoutService = logoutService;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("POST")) {
            exchange.getResponseHeaders().add("Allow", "POST");
            exchange.sendResponseHeaders(405, -1);
            return;
        }

        String cookieHeader =
                exchange.getRequestHeaders()
                        .getFirst("Cookie");

        Optional<String> rawSessionId =
                AuthCookies.readSession(cookieHeader);

        if (rawSessionId.isEmpty()) {
            clearAuthCookies(exchange);

            exchange.sendResponseHeaders(
                    204,
                    -1
            );

            return;
        }

        AuthenticatedSession authenticatedSession;

        try {
            authenticatedSession =
                    sessionAuthenticator.authenticate(
                            rawSessionId.get()
                    );
        } catch (UnauthenticatedException e) {
            clearAuthCookies(exchange);

            exchange.sendResponseHeaders(204, -1);

            return;
        }

        String rawCsrfToken =
                exchange.getRequestHeaders()
                        .getFirst("X-CSRF-Token");

        try {
            csrfVerifier.verify(
                    authenticatedSession,
                    rawCsrfToken
            );
        } catch (InvalidCsrfTokenException e) {
            exchange.sendResponseHeaders(403, -1);
            return;
        }

        logoutService.logout(rawSessionId.get());

        clearAuthCookies(exchange);

        exchange.sendResponseHeaders(204, -1);
    }

    private void clearAuthCookies(
            HttpExchange exchange
    ) {
        exchange.getResponseHeaders().add(
                "Set-Cookie",
                AuthCookies.clearSession()
        );

        exchange.getResponseHeaders().add(
                "Set-Cookie",
                AuthCookies.clearCsrf()
        );
    }
}
