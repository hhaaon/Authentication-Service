package com.hao.auth.security;

import com.password4j.Argon2Function;
import com.password4j.types.Argon2;

public final class Argon2PasswordHasher implements PasswordHasher {

    private final Argon2Function function;

    public Argon2PasswordHasher() {
        this(Argon2Function.getInstance(
                19456,
                2,
                1,
                32,
                Argon2.ID
        ));
    }

    Argon2PasswordHasher(Argon2Function function) {
        this.function = function;
    }

    @Override
    public String hash(String password) {
        return function.hash(password).getResult();
    }

    @Override
    public boolean matches(String password, String passwordHash) {
        Argon2Function verificationFunction =
                Argon2Function.getInstanceFromHash(passwordHash);

        return verificationFunction.check(password, passwordHash);
    }
}