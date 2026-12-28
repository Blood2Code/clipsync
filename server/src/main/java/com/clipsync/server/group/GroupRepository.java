package com.clipsync.server.group;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class GroupRepository {
    public record Group(UUID id, String name, OffsetDateTime createdAt) {}

    public record GroupKey(UUID id, String name, String wrappedKey) {}

    private final JdbcClient jdbc;

    public GroupRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    public UUID create(UUID userId, String name, String wrappedKey) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO clip_groups (id, user_id, name, wrapped_key, created_at) VALUES (:id, :uid, :n, :k, :now)")
                .param("id", id).param("uid", userId).param("n", name).param("k", wrappedKey)
                .param("now", OffsetDateTime.now()).update();
        return id;
    }

    public List<Group> list(UUID userId) {
        return jdbc.sql("SELECT id, name, created_at FROM clip_groups WHERE user_id = :uid ORDER BY created_at, id")
                .param("uid", userId)
                .query((rs, n) -> new Group(rs.getObject("id", UUID.class), rs.getString("name"),
                        rs.getObject("created_at", OffsetDateTime.class)))
                .list();
    }

    public boolean exists(UUID userId, UUID groupId) {
        return jdbc.sql("SELECT count(*) FROM clip_groups WHERE id = :id AND user_id = :uid")
                .param("id", groupId).param("uid", userId).query(Long.class).single() == 1;
    }

    /** The wrapped key is returned only for the caller's own group, never for the others. */
    public Optional<GroupKey> key(UUID userId, UUID groupId) {
        return jdbc.sql("SELECT id, name, wrapped_key FROM clip_groups WHERE id = :id AND user_id = :uid")
                .param("id", groupId).param("uid", userId)
                .query((rs, n) -> new GroupKey(rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("wrapped_key")))
                .optional();
    }

    /** The account's oldest group: where a device that logs in with a password lands. */
    public Optional<UUID> first(UUID userId) {
        return jdbc.sql("SELECT id FROM clip_groups WHERE user_id = :uid ORDER BY created_at, id LIMIT 1")
                .param("uid", userId).query(UUID.class).optional();
    }

    public boolean rename(UUID userId, UUID groupId, String name) {
        return jdbc.sql("UPDATE clip_groups SET name = :n WHERE id = :id AND user_id = :uid")
                .param("n", name).param("id", groupId).param("uid", userId).update() == 1;
    }

    /** Replaces the wrapped group key (key rotation). */
    public boolean rewrap(UUID userId, UUID groupId, String wrappedKey) {
        return jdbc.sql("UPDATE clip_groups SET wrapped_key = :k WHERE id = :id AND user_id = :uid")
                .param("k", wrappedKey).param("id", groupId).param("uid", userId).update() == 1;
    }

    public long deviceCount(UUID groupId) {
        return jdbc.sql("SELECT count(*) FROM devices WHERE group_id = :g").param("g", groupId).query(Long.class).single();
    }

    public long count(UUID userId) {
        return jdbc.sql("SELECT count(*) FROM clip_groups WHERE user_id = :uid").param("uid", userId).query(Long.class).single();
    }

    public boolean delete(UUID userId, UUID groupId) {
        return jdbc.sql("DELETE FROM clip_groups WHERE id = :id AND user_id = :uid")
                .param("id", groupId).param("uid", userId).update() == 1;
    }
}
