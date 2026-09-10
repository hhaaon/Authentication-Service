package com.hao.auth.repository;

import com.hao.auth.domain.Session;

import java.time.Instant;
import java.util.Optional;

public interface SessionRepository {
    Session save(Session session);

    Optional<Session> findValidBySessionHash(String sessionHash, Instant now);

    void updateIdleExpiration(String sessionHash, Instant newIdleExpiresAt);

    void deleteBySessionHash(String sessionHash);
}
