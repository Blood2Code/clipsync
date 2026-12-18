package com.clipsync.server.auth;

import com.clipsync.server.security.DevicePrincipal;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class DeviceRepository {
    /** "kind" is the platform: mac, android, web, windows, linux or other. */
    public record Device(UUID id, String name, String kind, UUID groupId, OffsetDateTime createdAt, OffsetDateTime lastSeenAt) {}

    /** The v1 schema only allows these in devices.kind; newer platforms are stored in devices.platform. */
    private static final Set<String> LEGACY_KINDS = Set.of("mac", "android", "web", "other");

    private final JdbcClient jdbc;

    public DeviceRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    public UUID create(UUID userId, UUID groupId, String name, String platform, String tokenHash) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO devices (id, user_id, group_id, name, kind, platform, token_hash, created_at)
                VALUES (:id, :uid, :gid, :name, :kind, :platform, :th, :now)
                """)
                .param("id", id).param("uid", userId).param("gid", groupId).param("name", name)
                .param("kind", LEGACY_KINDS.contains(platform) ? platform : "other").param("platform", platform)
                .param("th", tokenHash).param("now", OffsetDateTime.now())
                .update();
        return id;
    }

    /** Devices from before v2 have no group and are treated as unknown (their owner has to register again). */
    public Optional<DevicePrincipal> findByTokenHash(String tokenHash) {
        return jdbc.sql("SELECT id, user_id, platform, group_id FROM devices WHERE token_hash = :th AND group_id IS NOT NULL")
                .param("th", tokenHash)
                .query((rs, n) -> new DevicePrincipal(rs.getObject("user_id", UUID.class),
                        rs.getObject("id", UUID.class), rs.getString("platform"), rs.getObject("group_id", UUID.class)))
                .optional();
    }

    public void touch(UUID deviceId) {
        jdbc.sql("UPDATE devices SET last_seen_at = :now WHERE id = :id")
                .param("now", OffsetDateTime.now()).param("id", deviceId).update();
    }

    public List<Device> list(UUID userId) {
        return jdbc.sql("""
                SELECT id, name, platform, group_id, created_at, last_seen_at FROM devices
                WHERE user_id = :uid AND group_id IS NOT NULL ORDER BY created_at
                """)
                .param("uid", userId)
                .query((rs, n) -> new Device(rs.getObject("id", UUID.class), rs.getString("name"),
                        rs.getString("platform"), rs.getObject("group_id", UUID.class),
                        rs.getObject("created_at", OffsetDateTime.class),
                        rs.getObject("last_seen_at", OffsetDateTime.class)))
                .list();
    }

    public boolean delete(UUID userId, UUID deviceId) {
        return jdbc.sql("DELETE FROM devices WHERE id = :id AND user_id = :uid")
                .param("id", deviceId).param("uid", userId).update() == 1;
    }

    public boolean rename(UUID userId, UUID deviceId, String name) {
        return jdbc.sql("UPDATE devices SET name = :n WHERE id = :id AND user_id = :uid")
                .param("n", name).param("id", deviceId).param("uid", userId).update() == 1;
    }

    public boolean setGroup(UUID userId, UUID deviceId, UUID groupId) {
        return jdbc.sql("UPDATE devices SET group_id = :g WHERE id = :id AND user_id = :uid")
                .param("g", groupId).param("id", deviceId).param("uid", userId).update() == 1;
    }
}
