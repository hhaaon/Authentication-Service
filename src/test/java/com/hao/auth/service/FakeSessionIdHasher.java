package com.hao.auth.service;

import com.hao.auth.security.SessionIdHasher;

final class FakeSessionIdHasher implements SessionIdHasher {
    @Override
    public String hash(String rawSessionId) {
        return "hashed:" + rawSessionId;
    }
}
