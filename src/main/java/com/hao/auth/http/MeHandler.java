package com.hao.auth.http;

import com.hao.auth.service.SessionAuthenticationService;
import com.hao.auth.service.UnauthenticatedException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.util.Optional;

public class MeHandler  implements HttpHandler {
    private final SessionAuthenticationService
        sessionAuthenticationService;

    public MeHandler(
            SessionAuthenticationService sessionAuthenticationService
    ) {
        this.sessionAuthenticationService =
                sessionAuthenticationService;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("GET")) {
            exchange.getResponseHeaders().add("Allow", "GET");
            exchange.sendResponseHeaders(405, -1);
            return;
        }

        String cookie = exchange.getRequestHeaders().getFirst("Cookie");
        Optional<String> rawSessionId = SessionCookie.read(cookie);

        if (rawSessionId.isEmpty()) {
            exchange.sendResponseHeaders(401, -1);
            return;
        }

        long userId;

        try {
            userId = sessionAuthenticationService.authenticate(rawSessionId.get());
        } catch (UnauthenticatedException e) {
            exchange.sendResponseHeaders(401, -1);
            return;
        }

        exchange.sendResponseHeaders(200, -1);
    }
}
