-- Encrypted binary blobs (images, later files). The bytes live on disk (clipsync.blob-dir); this table is the index
-- used for access checks, the per-group quota and retention. The server never sees plaintext or keys.
CREATE TABLE blobs (
    id         UUID PRIMARY KEY,
    group_id   UUID   NOT NULL REFERENCES clip_groups (id) ON DELETE CASCADE,
    device_id  UUID,
    size       BIGINT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX idx_blobs_group ON blobs (group_id, created_at);
CREATE INDEX idx_blobs_created ON blobs (created_at);
