package com.clipsync.server.clip;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class ClipRepository {
    public record Clip(UUID id, String payload, OffsetDateTime createdAt, UUID deviceId) {}

    private final JdbcClient jdbc;

    public ClipRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    /** @return false when a clip with this id already exists for the user (idempotent retry) */
    public boolean insert(UUID userId, UUID deviceId, UUID id, String payload, OffsetDateTime createdAt) {
        try {
            return jdbc.sql("""
                    INSERT INTO clips (id, user_id, device_id, payload, created_at, received_at)
                    SELECT :id, :uid, :did, :payload, :created, :now
                    WHERE NOT EXISTS (SELECT 1 FROM clips WHERE user_id = :uid AND id = :id)
                    """)
                    .param("id", id).param("uid", userId).param("did", deviceId)
                    .param("payload", payload).param("created", createdAt).param("now", OffsetDateTime.now())
                    .update() == 1;
        } catch (org.springframework.dao.DuplicateKeyException race) {
            return false; // concurrent retry won the race; the transaction is rolled back by the caller
        }
    }

    public List<Clip> list(UUID userId, int limit) {
        return jdbc.sql("""
                SELECT id, payload, created_at, device_id FROM clips
                WHERE user_id = :uid ORDER BY received_at DESC, id LIMIT :limit
                """)
                .param("uid", userId).param("limit", limit)
                .query((rs, n) -> new Clip(rs.getObject("id", UUID.class), rs.getString("payload"),
                        rs.getObject("created_at", OffsetDateTime.class), rs.getObject("device_id", UUID.class)))
                .list();
    }

    public boolean delete(UUID userId, UUID id) {
        return jdbc.sql("DELETE FROM clips WHERE user_id = :uid AND id = :id")
                .param("uid", userId).param("id", id).update() == 1;
    }

    /** Keep only the newest {@code keep} clips of the user. */
    public void trim(UUID userId, int keep) {
        jdbc.sql("""
                DELETE FROM clips WHERE user_id = :uid AND id NOT IN (
                    SELECT id FROM (SELECT id FROM clips WHERE user_id = :uid
                                    ORDER BY received_at DESC, id LIMIT :keep) newest)
                """)
                .param("uid", userId).param("keep", keep).update();
    }

    public int purgeOlderThan(OffsetDateTime cutoff) {
        return jdbc.sql("DELETE FROM clips WHERE received_at < :cutoff").param("cutoff", cutoff).update();
    }
}
