package com.hao.auth.service;

import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SecureTokenHasher;

public final class LogoutService {
    private final SessionRepository sessionRepository;
    private final SecureTokenHasher secureTokenHasher;

    public LogoutService(
            SessionRepository sessionRepository,
            SecureTokenHasher secureTokenHasher
    ) {
        this.sessionRepository = sessionRepository;
        this.secureTokenHasher = secureTokenHasher;
    }

    public void logout(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()){
            return;
        }

        String sessionHash = secureTokenHasher.hash(rawSessionId);
        sessionRepository.deleteBySessionHash(sessionHash);
    }
}
