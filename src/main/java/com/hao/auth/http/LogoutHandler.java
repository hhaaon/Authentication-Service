package com.hao.auth.http;

import com.hao.auth.service.LogoutService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.util.Optional;

public class LogoutHandler implements HttpHandler {
    private final LogoutService logoutService;

    public LogoutHandler (
            LogoutService logoutService
    ) {
        this.logoutService = logoutService;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("POST")) {
            exchange.getResponseHeaders().add("Allow", "POST");
            exchange.sendResponseHeaders(405, -1);
            return;
        }

        String cookie = exchange.getRequestHeaders().getFirst("Cookie");
        Optional<String> rawSessionId = SessionCookie.read(cookie);

        if (rawSessionId.isPresent()) {
            logoutService.logout(rawSessionId.get());
        }

        exchange.getResponseHeaders().add(
                "Set-Cookie",
                SessionCookie.clear()
        );

        exchange.sendResponseHeaders(204, -1);
    }
}
