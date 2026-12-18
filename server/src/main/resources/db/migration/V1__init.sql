CREATE TABLE users (
    id            UUID PRIMARY KEY,
    username      VARCHAR(64)  NOT NULL UNIQUE,
    password_hash VARCHAR(100) NOT NULL,
    created_at    TIMESTAMP WITH TIME ZONE NOT NULL
);

-- Only the SHA-256 hash of a device token is stored.
CREATE TABLE devices (
    id           UUID PRIMARY KEY,
    user_id      UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         VARCHAR(100) NOT NULL,
    kind         VARCHAR(16)  NOT NULL CHECK (kind IN ('mac', 'android', 'web', 'other')),
    token_hash   VARCHAR(64)  NOT NULL UNIQUE,
    created_at   TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX idx_devices_user ON devices (user_id);

-- One-time pairing codes; only the hash is stored.
CREATE TABLE pair_codes (
    code_hash  VARCHAR(64) PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);

-- payload is always client-side encrypted: base64(nonce || ciphertext || tag)
CREATE TABLE clips (
    id          UUID NOT NULL,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_id   UUID REFERENCES devices (id) ON DELETE SET NULL,
    payload     TEXT NOT NULL,
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    received_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id, id)
);
CREATE INDEX idx_clips_user_received ON clips (user_id, received_at DESC);
