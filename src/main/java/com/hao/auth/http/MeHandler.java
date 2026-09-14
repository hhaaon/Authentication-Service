package com.hao.auth.http;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.service.CurrentUser;
import com.hao.auth.service.CurrentUserService;
import com.hao.auth.service.UnauthenticatedException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Optional;

public class MeHandler  implements HttpHandler {
    private final CurrentUserService
            currentUserService;
    private final ObjectMapper
            objectMapper;

    public MeHandler(
            CurrentUserService currentUserService,
            ObjectMapper objectMapper
    ) {
        this.currentUserService = currentUserService;
        this.objectMapper = objectMapper;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("GET")) {
            exchange.getResponseHeaders().add("Allow", "GET");
            exchange.sendResponseHeaders(405, -1);
            return;
        }

        String cookie = exchange.getRequestHeaders().getFirst("Cookie");
        Optional<String> rawSessionId = AuthCookies.readSession(cookie);

        if (rawSessionId.isEmpty()) {
            exchange.sendResponseHeaders(401, -1);
            return;
        }

        CurrentUser currentUser;

        try {
            currentUser =
                    currentUserService.getCurrentUser(rawSessionId.get());
        }
        catch (UnauthenticatedException e) {
            exchange.sendResponseHeaders(401, -1);
            return;
        }

        byte[] body = objectMapper.writeValueAsBytes(currentUser);

        exchange.getResponseHeaders().set(
                "Content-Type",
                "application/json"
        );

        exchange.sendResponseHeaders(
                200,
                body.length
        );

        try (OutputStream output =
                     exchange.getResponseBody()){
            output.write(body);
        }
    }
}
