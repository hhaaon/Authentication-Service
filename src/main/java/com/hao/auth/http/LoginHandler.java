package com.hao.auth.http;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.service.InvalidCredentialsException;
import com.hao.auth.service.LoginResult;
import com.hao.auth.service.LoginService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;

public class LoginHandler implements HttpHandler {

    private final ObjectMapper objectMapper;
    private final LoginService loginService;

    public LoginHandler(
            ObjectMapper objectMapper,
            LoginService loginService
    ) {
        this.objectMapper = objectMapper;
        this.loginService = loginService;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("POST")) {
            exchange.getResponseHeaders().add("Allow", "POST");
            exchange.sendResponseHeaders(405, -1);
            return;
        }

        LoginRequest request;

        try {
            request = objectMapper.readValue(
                    exchange.getRequestBody(),
                    LoginRequest.class
            );
        } catch (JsonProcessingException e) {
            exchange.sendResponseHeaders(400, -1);
            return;
        }

        if (request == null) {
            exchange.sendResponseHeaders(400, -1);
            return;
        }

        LoginResult result;

        try {
            result = loginService.authenticate(
                    request.email(),
                    request.password()
            );
        } catch (InvalidCredentialsException e) {
            exchange.sendResponseHeaders(401, -1);
            return;
        } catch (IllegalArgumentException e) {
            exchange.sendResponseHeaders(400, -1);
            return;
        }

        exchange.getResponseHeaders().add(
                "Set-Cookie",
                AuthCookies.createSession(result.rawSessionId())
        );

        exchange.getResponseHeaders().add(
                "Set-Cookie",
                AuthCookies.createCsrf(result.rawCsrfToken())
        );

        exchange.sendResponseHeaders(200, -1);
    }
}
