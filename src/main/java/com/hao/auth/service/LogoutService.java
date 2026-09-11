package com.hao.auth.service;

import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SessionIdHasher;

public final class LogoutService {
    private final SessionRepository sessionRepository;
    private final SessionIdHasher sessionIdHasher;

    public LogoutService(
            SessionRepository sessionRepository,
            SessionIdHasher sessionIdHasher
    ) {
        this.sessionRepository = sessionRepository;
        this.sessionIdHasher = sessionIdHasher;
    }

    public void logout(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()){
            return;
        }

        String sessionHash = sessionIdHasher.hash(rawSessionId);
        sessionRepository.deleteBySessionHash(sessionHash);
    }
}
