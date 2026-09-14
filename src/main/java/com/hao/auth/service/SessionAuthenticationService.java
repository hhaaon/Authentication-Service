package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SessionIdHasher;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

public class SessionAuthenticationService
        implements SessionAuthenticator{
    private final SessionRepository sessionRepository;
    private final SessionIdHasher sessionIdHasher;
    private final Clock clock;
    private static final Duration IDLE_TIMEOUT =
            Duration.ofMinutes(30);

    public SessionAuthenticationService(
            SessionRepository sessionRepository,
            SessionIdHasher sessionIdHasher,
            Clock clock
    )
    {
        this.sessionRepository = sessionRepository;
        this.sessionIdHasher = sessionIdHasher;
        this.clock = clock;
    }

    public long authenticate(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()) {
            throw new UnauthenticatedException();
        }

        String sessionHash = sessionIdHasher.hash(rawSessionId);

        Instant now = clock.instant();

        Optional<Session> found =
                sessionRepository.findValidBySessionHash(
                        sessionHash,
                        now
                );

        if (found.isEmpty()) {
            throw new UnauthenticatedException();
        }

        Session session = found.get();

        Instant candidate =
                now.plus(IDLE_TIMEOUT);

        Instant newIdleExpiresAt =
                candidate.isAfter(session.absoluteExpiresAt())
                        ? session.absoluteExpiresAt()
                        : candidate;

        session.extendIdleExpiration(newIdleExpiresAt);

        sessionRepository.updateIdleExpiration(sessionHash, newIdleExpiresAt);

        return session.userId();
    }
}
