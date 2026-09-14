package com.hao.auth.domain;

import java.time.Instant;

public class Session {
    private final String sessionHash;
    private final Long userId;
    private final String csrfTokenHash;
    private final Instant createdAt;
    private Instant idleExpiresAt;
    private final Instant absoluteExpiresAt;

    public Session(
            String sessionHash,
            Long userId,
            String csrfTokenHash,
            Instant createdAt,
            Instant idleExpiresAt,
            Instant absoluteExpiresAt) {
        if (sessionHash == null || sessionHash.isBlank()) {
          throw new IllegalArgumentException("sessionHash is required");
        }

        if (userId == null) {
            throw new IllegalArgumentException("userId is required");
        }

        if (csrfTokenHash == null || csrfTokenHash.isBlank()) {
            throw new IllegalArgumentException("csrfTokenHash is required");
        }

        if (createdAt == null || idleExpiresAt == null || absoluteExpiresAt == null) {
            throw new IllegalArgumentException("session timestamps are required");
        }

        if (createdAt.isAfter(idleExpiresAt)) {
            throw new IllegalArgumentException("createdAt must not be after idleExpiresAt");
        }

        if (idleExpiresAt.isAfter(absoluteExpiresAt)) {
            throw new IllegalArgumentException("idleExpiresAt must not be after absoluteExpiresAt");
        }

        this.sessionHash = sessionHash;
        this.userId = userId;
        this.csrfTokenHash = csrfTokenHash;
        this.createdAt = createdAt;
        this.idleExpiresAt =idleExpiresAt;
        this.absoluteExpiresAt = absoluteExpiresAt;
    }

    public void extendIdleExpiration(Instant newIdleExpiresAt) {
        if (newIdleExpiresAt == null) {
            throw new IllegalArgumentException("newIdleExpiresAt is required");
        }

        if (newIdleExpiresAt.isBefore(idleExpiresAt)) {
            throw new IllegalArgumentException("newIdleExpiresAt must not be before current idleExpiresAt");
        }

        if (newIdleExpiresAt.isAfter(absoluteExpiresAt)) {
            throw new IllegalArgumentException("newIdleExpiresAt must not come after absoluteExpiresAt");
        }

        this.idleExpiresAt = newIdleExpiresAt;
    }

    public String sessionHash() {
        return sessionHash;
    }

    public Long userId() {
        return userId;
    }

    public String csrfTokenHash() {
        return csrfTokenHash;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant idleExpiresAt() {
        return idleExpiresAt;
    }

    public Instant absoluteExpiresAt() {
        return absoluteExpiresAt;
    }
}
