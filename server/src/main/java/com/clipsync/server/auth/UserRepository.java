package com.clipsync.server.auth;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {
    public record User(UUID id, String username, String passwordHash) {}

    private final JdbcClient jdbc;

    public UserRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    /** @return false if the username is already taken */
    public boolean insert(UUID id, String username, String passwordHash) {
        try {
            return jdbc.sql("""
                    INSERT INTO users (id, username, password_hash, created_at)
                    SELECT :id, :u, :p, :now WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = :u)
                    """)
                    .param("id", id).param("u", username).param("p", passwordHash)
                    .param("now", OffsetDateTime.now())
                    .update() == 1;
        } catch (org.springframework.dao.DuplicateKeyException race) {
            return false;
        }
    }

    public Optional<User> findByUsername(String username) {
        return jdbc.sql("SELECT id, username, password_hash FROM users WHERE username = :u")
                .param("u", username)
                .query((rs, n) -> new User(rs.getObject("id", UUID.class), rs.getString("username"),
                        rs.getString("password_hash")))
                .optional();
    }
}
