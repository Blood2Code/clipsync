package com.clipsync.server.auth;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {
    /** salt and wrappedAccountKey are null for accounts created before v2. */
    public record User(UUID id, String username, String passwordHash, String salt, String wrappedAccountKey) {
        public boolean legacy() { return wrappedAccountKey == null; }
    }

    private final JdbcClient jdbc;

    public UserRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    /** @return false if the username is already taken */
    public boolean insert(UUID id, String username, String authHash, String salt, String wrappedAccountKey) {
        try {
            return jdbc.sql("""
                    INSERT INTO users (id, username, password_hash, kdf_salt, wrapped_account_key, created_at)
                    SELECT :id, :u, :p, :salt, :wak, :now WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = :u)
                    """)
                    .param("id", id).param("u", username).param("p", authHash).param("salt", salt)
                    .param("wak", wrappedAccountKey).param("now", OffsetDateTime.now())
                    .update() == 1;
        } catch (org.springframework.dao.DuplicateKeyException race) {
            return false;
        }
    }

    /** An account created through SSO. @return false if the username or the SSO identity is already used */
    public boolean insertSso(UUID id, String username, String authHash, String salt, String wrappedAccountKey, String ssoSubject) {
        try {
            return jdbc.sql("""
                    INSERT INTO users (id, username, password_hash, kdf_salt, wrapped_account_key, created_at, sso_subject)
                    SELECT :id, :u, :p, :salt, :wak, :now, :sub
                    WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = :u OR sso_subject = :sub)
                    """)
                    .param("id", id).param("u", username).param("p", authHash).param("salt", salt)
                    .param("wak", wrappedAccountKey).param("now", OffsetDateTime.now()).param("sub", ssoSubject)
                    .update() == 1;
        } catch (org.springframework.dao.DuplicateKeyException race) {
            return false;
        }
    }

    public Optional<User> findBySsoSubject(String subject) {
        return jdbc.sql("SELECT id, username, password_hash, kdf_salt, wrapped_account_key FROM users WHERE sso_subject = :s")
                .param("s", subject).query(this::map).optional();
    }

    public Optional<User> findByUsername(String username) {
        return jdbc.sql("SELECT id, username, password_hash, kdf_salt, wrapped_account_key FROM users WHERE username = :u")
                .param("u", username).query(this::map).optional();
    }

    public Optional<User> findById(UUID id) {
        return jdbc.sql("SELECT id, username, password_hash, kdf_salt, wrapped_account_key FROM users WHERE id = :id")
                .param("id", id).query(this::map).optional();
    }

    private User map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new User(rs.getObject("id", UUID.class), rs.getString("username"), rs.getString("password_hash"),
                rs.getString("kdf_salt"), rs.getString("wrapped_account_key"));
    }
}
