CREATE TABLE users
(
    id            BIGSERIAL PRIMARY KEY,
    email         VARCHAR(320) NOT NULL UNIQUE,
    password_hash TEXT         NOT NULL
);

CREATE TABLE sessions
(
    session_hash CHAR(64) PRIMARY KEY,
    user_id BIGINT NOT NULL,
    csrf_token_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,

    CONSTRAINT fk_sessions_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE,

    CONSTRAINT chk_session_expiration
        CHECK (
                created_at <= idle_expires_at
                AND idle_expires_at <= absolute_expires_at
            )
);