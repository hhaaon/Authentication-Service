package com.hao.auth.security;

import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

// Limits how many passwords are hashed at the same time. Each Argon2id hash
// needs 19 MB, so many logins at once could use up a small server's memory.
public final class LimitedPasswordHasher implements PasswordHasher {

    private final PasswordHasher passwordHasher;
    private final Semaphore slots;

    public LimitedPasswordHasher(
            PasswordHasher passwordHasher,
            int maxConcurrentHashes
    ) {
        this.passwordHasher = passwordHasher;
        this.slots = new Semaphore(maxConcurrentHashes);
    }

    @Override
    public String hash(String password) {
        return inSlot(
                () -> passwordHasher.hash(password)
        );
    }

    @Override
    public boolean matches(String password, String passwordHash) {
        return inSlot(
                () -> passwordHasher.matches(password, passwordHash)
        );
    }

    private <T> T inSlot(Supplier<T> work) {
        slots.acquireUninterruptibly();

        try {
            return work.get();
        } finally {
            slots.release();
        }
    }
}
