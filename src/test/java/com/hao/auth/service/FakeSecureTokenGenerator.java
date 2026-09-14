package com.hao.auth.service;

import com.hao.auth.security.SecureTokenGenerator;

final class FakeSecureTokenGenerator implements SecureTokenGenerator {

    @Override
    public String generate() {
        return "raw-session-id";
    }
}
