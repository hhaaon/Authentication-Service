package com.hao.auth.security;

public interface SessionIdHasher {
    String hash(String rawSessionId);
}


