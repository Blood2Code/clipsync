package com.clipsync.server.admin;

import com.clipsync.server.blob.BlobStore;
import com.clipsync.server.common.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

/**
 * Operator console API. It can count and remove accounts but cannot read anything: clips are ciphertext here as everywhere.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {
    private static final Logger log = LoggerFactory.getLogger(AdminController.class);

    public record LoginRequest(String username, String password) {}
    public record UserRow(UUID id, String username, OffsetDateTime createdAt, boolean sso, long devices, OffsetDateTime lastSeenAt, long blobBytes) {}

    private final AdminAuth auth;
    private final JdbcClient jdbc;
    private final BlobStore blobStore;

    public AdminController(AdminAuth auth, JdbcClient jdbc, BlobStore blobStore) {
        this.auth = auth; this.jdbc = jdbc; this.blobStore = blobStore;
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody LoginRequest body, HttpServletRequest req) {
        String token = auth.login(req.getRemoteAddr(), body.username(), body.password());
        log.info("admin signed in from {}", req.getRemoteAddr());
        return Map.of("token", token);
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@RequestHeader("Authorization") String header) { auth.logout(header.substring(7).trim()); }

    @GetMapping("/stats")
    public Map<String, Object> stats() {
        var day = OffsetDateTime.now().minusDays(1);
        var week = OffsetDateTime.now().minusDays(7);
        return Map.of(
                "users", count("SELECT COUNT(*) FROM users"),
                "usersLastWeek", jdbc.sql("SELECT COUNT(*) FROM users WHERE created_at > :t").param("t", week).query(Long.class).single(),
                "devices", count("SELECT COUNT(*) FROM devices"),
                "activeDevices24h", jdbc.sql("SELECT COUNT(*) FROM devices WHERE last_seen_at > :t").param("t", day).query(Long.class).single(),
                "clips", count("SELECT COUNT(*) FROM clips"),
                "blobs", count("SELECT COUNT(*) FROM blobs"),
                "blobBytes", count("SELECT COALESCE(SUM(size), 0) FROM blobs"));
    }

    @GetMapping("/users")
    public List<UserRow> users(@RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "100") int limit) {
        String like = "%" + q.toLowerCase().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
        return jdbc.sql("""
                SELECT u.id, u.username, u.created_at, (u.sso_subject IS NOT NULL) AS sso,
                       (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS devices,
                       (SELECT MAX(d.last_seen_at) FROM devices d WHERE d.user_id = u.id) AS last_seen,
                       (SELECT COALESCE(SUM(b.size), 0) FROM blobs b JOIN clip_groups g ON g.id = b.group_id WHERE g.user_id = u.id) AS blob_bytes
                FROM users u WHERE LOWER(u.username) LIKE :like ESCAPE '\\'
                ORDER BY u.created_at DESC LIMIT :limit
                """)
                .param("like", like).param("limit", Math.max(1, Math.min(limit, 500)))
                .query((rs, i) -> new UserRow(rs.getObject("id", UUID.class), rs.getString("username"),
                        rs.getObject("created_at", OffsetDateTime.class), rs.getBoolean("sso"), rs.getLong("devices"),
                        rs.getObject("last_seen", OffsetDateTime.class), rs.getLong("blob_bytes")))
                .list();
    }

    /** Removes the account with its devices, groups, clips and encrypted files. This cannot be undone. */
    @DeleteMapping("/users/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void deleteUser(@PathVariable UUID id) {
        var files = jdbc.sql("SELECT b.id FROM blobs b JOIN clip_groups g ON g.id = b.group_id WHERE g.user_id = :u")
                .param("u", id).query(UUID.class).list();
        // devices point at groups without a cascade of their own, so they must go before the account takes its groups along
        jdbc.sql("DELETE FROM devices WHERE user_id = :u").param("u", id).update();
        if (jdbc.sql("DELETE FROM users WHERE id = :u").param("u", id).update() == 0) {
            throw new ApiException(HttpStatus.NOT_FOUND, "not_found", "user not found");
        }
        files.forEach(blobStore::delete);
        log.info("admin deleted user {} ({} files)", id, files.size());
    }

    private long count(String sql) { return jdbc.sql(sql).query(Long.class).single(); }
}
