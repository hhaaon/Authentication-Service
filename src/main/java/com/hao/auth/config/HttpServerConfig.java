package com.hao.auth.config;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.concurrent.Executors;

public final class HttpServerConfig {

    // Each request can open its own PostgreSQL connection, and PostgreSQL
    // allows 100 by default. This leaves room for three copies of the service.
    static final int MAX_CONCURRENT_REQUESTS = 32;

    private HttpServerConfig() {
    }

    public static HttpServer createServer(int port) throws IOException {

        HttpServer server =
                HttpServer.create(
                        new InetSocketAddress(port),
                        0
                );

        server.setExecutor(
                Executors.newFixedThreadPool(MAX_CONCURRENT_REQUESTS)
        );

        return server;
    }
}
