package com.clipsync.server.admin;

import com.clipsync.server.common.ApiException;
import com.clipsync.server.common.RateLimiter;
import com.clipsync.server.config.AppProperties;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * The operator's login: one username and one password from the environment, no second factor, no database row.
 * A successful login returns a random token that lives in memory for a few hours (a restart signs the admin out).
 */
@Component
public class AdminAuth {
    private static final Duration LIFETIME = Duration.ofHours(8);

    private final AppProperties props;
    private final RateLimiter limiter;
    private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder(12);
    private final String passwordHash;
    private final byte[] usernameDigest;
    private final ConcurrentHashMap<String, Long> tokens = new ConcurrentHashMap<>(); // sha-256(token) -> expiry nanos
    private final SecureRandom random = new SecureRandom();

    public AdminAuth(AppProperties props, RateLimiter limiter) {
        this.props = props;
        this.limiter = limiter;
        this.passwordHash = props.adminEnabled() ? bcrypt.encode(props.adminPassword()) : bcrypt.encode("unused-" + System.nanoTime());
        this.usernameDigest = sha(props.adminUsername());
    }

    public String login(String clientKey, String username, String password) {
        if (!props.adminEnabled()) throw new ApiException(HttpStatus.NOT_FOUND, "not_found", "not found");
        limiter.check("admin:" + clientKey);
        // always do both checks, so timing does not tell which of the two was wrong
        boolean userOk = MessageDigest.isEqual(sha(username == null ? "" : username), usernameDigest);
        boolean passOk = bcrypt.matches(password == null ? "" : password, passwordHash);
        if (!userOk || !passOk) throw new ApiException(HttpStatus.UNAUTHORIZED, "bad_credentials", "wrong username or password");
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        long now = System.nanoTime();
        tokens.values().removeIf(exp -> exp < now);
        tokens.put(hash(token), now + LIFETIME.toNanos());
        return token;
    }

    public boolean valid(String token) {
        Long exp = tokens.get(hash(token));
        return exp != null && exp >= System.nanoTime();
    }

    public void logout(String token) { tokens.remove(hash(token)); }

    private static String hash(String token) { return Base64.getEncoder().encodeToString(sha(token)); }

    private static byte[] sha(String s) {
        try { return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
