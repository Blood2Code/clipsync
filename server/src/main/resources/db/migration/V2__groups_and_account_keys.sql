-- v2: the encryption key is derived from the password on the client (Argon2id). The server stores only
--   * the KDF salt,
--   * the account key wrapped with a key that is derived from the password (it cannot unwrap it),
--   * for each group, the group key wrapped with the account key.
-- Every device belongs to exactly one group; clips are shared only inside a group.
-- Accounts created before v2 have no wrapped_account_key and cannot log in again (devices get 401: re-register).

ALTER TABLE users ADD COLUMN kdf_salt VARCHAR(64);
ALTER TABLE users ADD COLUMN wrapped_account_key TEXT;

CREATE TABLE clip_groups (
    id          UUID PRIMARY KEY,
    user_id     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name        VARCHAR(60) NOT NULL,
    wrapped_key TEXT        NOT NULL,
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX idx_groups_user ON clip_groups (user_id, created_at);

ALTER TABLE devices ADD COLUMN group_id UUID REFERENCES clip_groups (id);
-- the real platform (mac, android, web, windows, linux, other); "kind" keeps the v1 values
ALTER TABLE devices ADD COLUMN platform VARCHAR(16);
ALTER TABLE clips ADD COLUMN group_id UUID REFERENCES clip_groups (id) ON DELETE CASCADE;
ALTER TABLE pair_codes ADD COLUMN group_id UUID REFERENCES clip_groups (id) ON DELETE CASCADE;
CREATE INDEX idx_clips_group_received ON clips (group_id, received_at DESC);
