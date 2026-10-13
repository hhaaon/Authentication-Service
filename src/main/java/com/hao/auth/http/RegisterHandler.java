package com.hao.auth.http;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.hao.auth.repository.DuplicateEmailException;
import com.hao.auth.service.RegistrationService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;

public class RegisterHandler implements HttpHandler {
    private final ObjectMapper objectMapper;
    private final RegistrationService registrationService;

    public RegisterHandler(
            ObjectMapper objectMapper,
            RegistrationService registrationService
    ) {
        this.objectMapper = objectMapper;
        this.registrationService = registrationService;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("POST")) {
            exchange.getResponseHeaders().add("Allow", "POST");
            exchange.sendResponseHeaders(405, -1);
            return;
        }

        RegisterRequest registerRequest;

        try {
            registerRequest = objectMapper.readValue(
                    exchange.getRequestBody(),
                    RegisterRequest.class
            );
        } catch (JsonProcessingException e) {
            exchange.sendResponseHeaders(400, -1);
            return;
        }

        if (registerRequest == null) {
            exchange.sendResponseHeaders(400, -1);
            return;
        }

        try {
            registrationService.register(
                    registerRequest.email(),
                    registerRequest.password());
        } catch (DuplicateEmailException e) {
            exchange.sendResponseHeaders(409, -1);
            return;
        } catch (IllegalArgumentException e) {
            exchange.sendResponseHeaders(400, -1);
            return;
        }

        exchange.sendResponseHeaders(201, -1);
    }
}
