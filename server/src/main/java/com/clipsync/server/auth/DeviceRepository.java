package com.clipsync.server.auth;

import com.clipsync.server.security.DevicePrincipal;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class DeviceRepository {
    public record Device(UUID id, String name, String kind, OffsetDateTime createdAt, OffsetDateTime lastSeenAt) {}

    private final JdbcClient jdbc;

    public DeviceRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    public UUID create(UUID userId, String name, String kind, String tokenHash) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO devices (id, user_id, name, kind, token_hash, created_at)
                VALUES (:id, :uid, :name, :kind, :th, :now)
                """)
                .param("id", id).param("uid", userId).param("name", name).param("kind", kind)
                .param("th", tokenHash).param("now", OffsetDateTime.now())
                .update();
        return id;
    }

    public Optional<DevicePrincipal> findByTokenHash(String tokenHash) {
        return jdbc.sql("SELECT id, user_id, kind FROM devices WHERE token_hash = :th")
                .param("th", tokenHash)
                .query((rs, n) -> new DevicePrincipal(rs.getObject("user_id", UUID.class),
                        rs.getObject("id", UUID.class), rs.getString("kind")))
                .optional();
    }

    public void touch(UUID deviceId) {
        jdbc.sql("UPDATE devices SET last_seen_at = :now WHERE id = :id")
                .param("now", OffsetDateTime.now()).param("id", deviceId).update();
    }

    public List<Device> list(UUID userId) {
        return jdbc.sql("""
                SELECT id, name, kind, created_at, last_seen_at FROM devices
                WHERE user_id = :uid ORDER BY created_at
                """)
                .param("uid", userId)
                .query((rs, n) -> new Device(rs.getObject("id", UUID.class), rs.getString("name"),
                        rs.getString("kind"), rs.getObject("created_at", OffsetDateTime.class),
                        rs.getObject("last_seen_at", OffsetDateTime.class)))
                .list();
    }

    public boolean delete(UUID userId, UUID deviceId) {
        return jdbc.sql("DELETE FROM devices WHERE id = :id AND user_id = :uid")
                .param("id", deviceId).param("uid", userId).update() == 1;
    }
}
