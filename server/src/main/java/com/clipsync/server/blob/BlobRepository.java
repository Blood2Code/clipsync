package com.clipsync.server.blob;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class BlobRepository {
    public record Blob(UUID id, UUID groupId, long size) {}

    private final JdbcClient jdbc;

    public BlobRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    /** @return false if the id already exists (works on PostgreSQL and H2 alike) */
    public boolean insert(UUID id, UUID groupId, UUID deviceId, long size) {
        try {
            return jdbc.sql("INSERT INTO blobs (id, group_id, device_id, size, created_at) VALUES (:id, :g, :d, :s, :t)")
                    .param("id", id).param("g", groupId).param("d", deviceId).param("s", size).param("t", OffsetDateTime.now())
                    .update() == 1;
        } catch (org.springframework.dao.DuplicateKeyException e) {
            return false;
        }
    }

    public Optional<Blob> find(UUID id) {
        return jdbc.sql("SELECT id, group_id, size FROM blobs WHERE id = :id").param("id", id)
                .query((rs, n) -> new Blob(rs.getObject("id", UUID.class), rs.getObject("group_id", UUID.class), rs.getLong("size")))
                .optional();
    }

    public long usedBytes(UUID groupId) {
        return jdbc.sql("SELECT COALESCE(SUM(size), 0) FROM blobs WHERE group_id = :g").param("g", groupId).query(Long.class).single();
    }

    public long usedBytesByUser(UUID groupId) {
        return jdbc.sql("SELECT COALESCE(SUM(b.size), 0) FROM blobs b JOIN clip_groups g ON g.id = b.group_id WHERE g.user_id = (SELECT user_id FROM clip_groups WHERE id = :g)")
                .param("g", groupId).query(Long.class).single();
    }

    public List<UUID> idsOfGroup(UUID groupId) {
        return jdbc.sql("SELECT id FROM blobs WHERE group_id = :g").param("g", groupId).query(UUID.class).list();
    }

    public boolean delete(UUID groupId, UUID id) {
        return jdbc.sql("DELETE FROM blobs WHERE id = :id AND group_id = :g").param("id", id).param("g", groupId).update() == 1;
    }

    public List<UUID> idsOlderThan(OffsetDateTime cutoff) {
        return jdbc.sql("SELECT id FROM blobs WHERE created_at < :c").param("c", cutoff).query(UUID.class).list();
    }

    public int deleteAll(List<UUID> ids) {
        int n = 0;
        for (UUID id : ids) n += jdbc.sql("DELETE FROM blobs WHERE id = :id").param("id", id).update();
        return n;
    }

    public boolean exists(UUID id) {
        return jdbc.sql("SELECT COUNT(*) FROM blobs WHERE id = :id").param("id", id).query(Long.class).single() > 0;
    }
}
