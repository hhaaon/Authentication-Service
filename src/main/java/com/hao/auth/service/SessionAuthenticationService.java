package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;
import com.hao.auth.security.SecureTokenHasher;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

public class SessionAuthenticationService
        implements SessionAuthenticator{
    private final SessionRepository sessionRepository;
    private final SecureTokenHasher secureTokenHasher;
    private final Clock clock;
    private static final Duration IDLE_TIMEOUT =
            Duration.ofMinutes(30);

    public SessionAuthenticationService(
            SessionRepository sessionRepository,
            SecureTokenHasher secureTokenHasher,
            Clock clock
    )
    {
        this.sessionRepository = sessionRepository;
        this.secureTokenHasher = secureTokenHasher;
        this.clock = clock;
    }

    public AuthenticatedSession authenticate(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()) {
            throw new UnauthenticatedException();
        }

        String sessionHash = secureTokenHasher.hash(rawSessionId);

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

        Instant cappedCandidate =
                candidate.isAfter(session.absoluteExpiresAt())
                        ? session.absoluteExpiresAt()
                        : candidate;

        if (cappedCandidate.isAfter(session.idleExpiresAt())) {
            session.extendIdleExpiration(
                    cappedCandidate
            );

            sessionRepository.updateIdleExpiration(
                    sessionHash,
                    cappedCandidate
            );
        }

        return new AuthenticatedSession(
                session.userId(),
                session.csrfTokenHash()
        );
    }
}
