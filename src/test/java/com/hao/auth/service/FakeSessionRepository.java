package com.hao.auth.service;

import com.hao.auth.domain.Session;
import com.hao.auth.repository.SessionRepository;

import java.time.Instant;
import java.util.Optional;

public class FakeSessionRepository implements SessionRepository {
    private Session savedSession;

    @Override
    public Session save(Session session) {
        this.savedSession = session;
        return session;
    }

    @Override
    public Optional<Session> findValidBySessionHash(String sessionHash) {

        return Optional.empty();
    }

    @Override
    public void deleteBySessionHash(String sessionHash) {
    }

    @Override
    public void updateIdleExpiration(String sessionHash, Instant newIdleExpiresAt) {
    }

    Session savedSession() {
        return savedSession;
    }
}
