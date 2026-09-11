package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;

import java.time.Instant;
import java.util.Optional;

public class FakeSessionRepository implements SessionRepository {
    private Session savedSession;
    private Session sessionToFind;
    private String deletedSessionHash;

    private String updatedSessionHash;
    private Instant updatedIdleExpireAt;

    void setSessionToFind(Session session) {
        this.sessionToFind = session;
    }

    @Override
    public Session save(Session session) {
        this.savedSession = session;
        return session;
    }

    @Override
    public Optional<Session> findValidBySessionHash(
            String sessionHash,
            Instant now
    ) {
        return Optional.ofNullable(sessionToFind);
    }

    @Override
    public void deleteBySessionHash(String sessionHash) {
        this.deletedSessionHash = sessionHash;
    }

    @Override
    public void updateIdleExpiration(
            String sessionHash,
            Instant newIdleExpiresAt
    ) {
        this.updatedSessionHash = sessionHash;
        this.updatedIdleExpireAt = newIdleExpiresAt;
    }

    String updatedSessionHash() {
        return updatedSessionHash;
    }

    Instant updatedIdleExpiresAt() {
        return updatedIdleExpireAt;
    }

    Session savedSession() {
        return savedSession;
    }

    String deletedSessionHash() {
        return deletedSessionHash;
    }
}
