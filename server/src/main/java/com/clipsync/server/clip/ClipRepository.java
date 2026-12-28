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
    public boolean insert(UUID userId, UUID groupId, UUID deviceId, UUID id, String payload, OffsetDateTime createdAt) {
        try {
            return jdbc.sql("""
                    INSERT INTO clips (id, user_id, group_id, device_id, payload, created_at, received_at)
                    SELECT :id, :uid, :gid, :did, :payload, :created, :now
                    WHERE NOT EXISTS (SELECT 1 FROM clips WHERE user_id = :uid AND id = :id)
                    """)
                    .param("id", id).param("uid", userId).param("gid", groupId).param("did", deviceId)
                    .param("payload", payload).param("created", createdAt).param("now", OffsetDateTime.now())
                    .update() == 1;
        } catch (org.springframework.dao.DuplicateKeyException race) {
            return false; // concurrent retry won the race; the transaction is rolled back by the caller
        }
    }

    public List<Clip> list(UUID groupId, int limit) {
        return jdbc.sql("""
                SELECT id, payload, created_at, device_id FROM clips
                WHERE group_id = :gid ORDER BY received_at DESC, id LIMIT :limit
                """)
                .param("gid", groupId).param("limit", limit)
                .query((rs, n) -> new Clip(rs.getObject("id", UUID.class), rs.getString("payload"),
                        rs.getObject("created_at", OffsetDateTime.class), rs.getObject("device_id", UUID.class)))
                .list();
    }

    public boolean delete(UUID groupId, UUID id) {
        return jdbc.sql("DELETE FROM clips WHERE group_id = :gid AND id = :id")
                .param("gid", groupId).param("id", id).update() == 1;
    }

    /** Every clip of the group (they are encrypted with a key that was just replaced). */
    public int deleteAllOfGroup(UUID groupId) {
        return jdbc.sql("DELETE FROM clips WHERE group_id = :gid").param("gid", groupId).update();
    }

    /** Keep only the newest {@code keep} clips of the group. */
    public void trim(UUID groupId, int keep) {
        jdbc.sql("""
                DELETE FROM clips WHERE group_id = :gid AND id NOT IN (
                    SELECT id FROM (SELECT id FROM clips WHERE group_id = :gid
                                    ORDER BY received_at DESC, id LIMIT :keep) newest)
                """)
                .param("gid", groupId).param("keep", keep).update();
    }

    public int purgeOlderThan(OffsetDateTime cutoff) {
        return jdbc.sql("DELETE FROM clips WHERE received_at < :cutoff").param("cutoff", cutoff).update();
    }
}
