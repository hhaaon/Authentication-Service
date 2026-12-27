package com.hao.auth.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LimitedPasswordHasherTest {

    // Hashes stay busy until the test releases them.
    private final Semaphore busyHashes = new Semaphore(0);
    private final CountDownLatch release = new CountDownLatch(1);

    private final ExecutorService logins =
            Executors.newCachedThreadPool();

    @AfterEach
    void tearDown() {
        release.countDown();
        logins.shutdownNow();
    }

    @Test
    void hashAndMatches_moreThanAllowedAtOnce_waitForTheirTurn()
            throws Exception {

        // arrange
        PasswordHasher hasher =
                new LimitedPasswordHasher(new BusyPasswordHasher(), 2);

        // act
        List<Future<Boolean>> results = new ArrayList<>();

        for (int i = 0; i < 3; i++) {
            results.add(logins.submit(
                    () -> hasher.hash("secret").equals("hashed:secret")
            ));
            results.add(logins.submit(
                    () -> hasher.matches("secret", "hashed:secret")
            ));
        }

        // assert
        assertTrue(busyHashes.tryAcquire(2, 10, TimeUnit.SECONDS));
        assertFalse(busyHashes.tryAcquire(300, TimeUnit.MILLISECONDS));

        release.countDown();

        for (Future<Boolean> result : results) {
            assertTrue(result.get(10, TimeUnit.SECONDS));
        }
    }

    @Test
    void hash_failure_freesItsSlot() {
        // arrange
        PasswordHasher hasher =
                new LimitedPasswordHasher(new FailingPasswordHasher(), 1);

        // act
        assertThrows(
                IllegalStateException.class,
                () -> hasher.hash("secret")
        );

        // assert
        assertTimeoutPreemptively(
                Duration.ofSeconds(10),
                () -> assertThrows(
                        IllegalStateException.class,
                        () -> hasher.hash("secret")
                )
        );
    }

    private final class BusyPasswordHasher implements PasswordHasher {

        @Override
        public String hash(String password) {
            waitForRelease();
            return "hashed:" + password;
        }

        @Override
        public boolean matches(String password, String passwordHash) {
            waitForRelease();
            return ("hashed:" + password).equals(passwordHash);
        }

        private void waitForRelease() {
            busyHashes.release();

            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static final class FailingPasswordHasher implements PasswordHasher {

        @Override
        public String hash(String password) {
            throw new IllegalStateException("hashing failed");
        }

        @Override
        public boolean matches(String password, String passwordHash) {
            throw new IllegalStateException("hashing failed");
        }
    }
}
