package com.hao.auth.config;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpServerConfigTest {

    // Requests for /slow stay inside until the test releases them.
    private final Semaphore slowRequestsInside = new Semaphore(0);
    private final CountDownLatch release = new CountDownLatch(1);

    private final HttpClient httpClient =
            HttpClient.newHttpClient();

    private HttpServer server;

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServerConfig.createServer(0);

        server.createContext("/slow", exchange -> {
            slowRequestsInside.release();
            waitForRelease();
            answer(exchange);
        });

        server.createContext("/fast", this::answer);

        server.start();
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        server.stop(0);
        ((ExecutorService) server.getExecutor()).close();
    }

    @Test
    void createServer_slowRequest_doesNotHoldUpOthers()
            throws Exception {

        CompletableFuture<HttpResponse<Void>> slowRequest =
                open("/slow");

        assertTrue(
                slowRequestsInside.tryAcquire(10, TimeUnit.SECONDS)
        );

        assertAnswered(open("/fast"));
        assertFalse(slowRequest.isDone());

        release.countDown();

        assertAnswered(slowRequest);
    }

    @Test
    void createServer_requestsBeyondTheLimit_waitForTheirTurn()
            throws Exception {

        int limit =
                HttpServerConfig.MAX_CONCURRENT_REQUESTS;

        List<CompletableFuture<HttpResponse<Void>>> requests =
                new ArrayList<>();

        for (int i = 0; i < limit + 8; i++) {
            requests.add(open("/slow"));
        }

        // As many as allowed get in, and no more.
        assertTrue(
                slowRequestsInside.tryAcquire(limit, 10, TimeUnit.SECONDS)
        );
        assertFalse(
                slowRequestsInside.tryAcquire(300, TimeUnit.MILLISECONDS)
        );

        release.countDown();

        for (CompletableFuture<HttpResponse<Void>> request : requests) {
            assertAnswered(request);
        }
    }

    private CompletableFuture<HttpResponse<Void>> open(String path) {
        HttpRequest request =
                HttpRequest.newBuilder()
                        .uri(
                                URI.create(
                                        "http://127.0.0.1:"
                                                + server.getAddress().getPort()
                                                + path
                                )
                        )
                        .build();

        return httpClient.sendAsync(
                request,
                HttpResponse.BodyHandlers.discarding()
        );
    }

    private void assertAnswered(
            CompletableFuture<HttpResponse<Void>> request
    ) throws Exception {
        assertEquals(
                204,
                request.get(10, TimeUnit.SECONDS).statusCode()
        );
    }

    private void answer(HttpExchange exchange) throws IOException {
        exchange.sendResponseHeaders(204, -1);
        exchange.close();
    }

    private void waitForRelease() {
        try {
            release.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
