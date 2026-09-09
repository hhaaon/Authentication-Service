package com.hao.auth.service;

import com.hao.auth.security.SessionIdGenerator;

final class FakeSessionIdGenerator implements SessionIdGenerator {

    @Override
    public String generate() {
        return "raw-session-id";
    }
}
