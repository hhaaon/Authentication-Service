package com.hao.auth.http;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpPrincipal;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.URI;

final class FakeHttpExchange extends HttpExchange {

    private final String method;
    private final InputStream requestBody;
    private final Headers requestHeaders = new Headers();
    private final Headers responseHeaders = new Headers();
    private final ByteArrayOutputStream responseBody =
            new ByteArrayOutputStream();

    private int responseStatus = -1;

    FakeHttpExchange(String method, String body) {
        this.method = method;
        this.requestBody =
                new ByteArrayInputStream(body.getBytes());
    }

    int responseStatus() {
        return responseStatus;
    }

    byte[] responseBodyBytes() {
        return responseBody.toByteArray();
    }

    @Override
    public String getRequestMethod() {
        return method;
    }

    @Override
    public InputStream getRequestBody() {
        return requestBody;
    }

    @Override
    public Headers getRequestHeaders() {
        return requestHeaders;
    }

    @Override
    public Headers getResponseHeaders() {
        return responseHeaders;
    }

    @Override
    public OutputStream getResponseBody() {
        return responseBody;
    }

    @Override
    public void sendResponseHeaders(
            int rCode,
            long responseLength
    ) {
        this.responseStatus = rCode;
    }

    @Override public URI getRequestURI() { return URI.create("/login"); }
    @Override public HttpContext getHttpContext() { return null; }
    @Override public void close() {}
    @Override public InetSocketAddress getRemoteAddress() { return null; }
    @Override public int getResponseCode() { return responseStatus; }
    @Override public InetSocketAddress getLocalAddress() { return null; }
    @Override public String getProtocol() { return "HTTP/1.1"; }
    @Override public Object getAttribute(String name) { return null; }
    @Override public void setAttribute(String name, Object value) {}
    @Override public void setStreams(InputStream i, OutputStream o) {}
    @Override public HttpPrincipal getPrincipal() { return null; }
}