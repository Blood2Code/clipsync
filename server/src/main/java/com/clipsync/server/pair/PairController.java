package com.clipsync.server.pair;

import com.clipsync.server.auth.DeviceRepository;
import com.clipsync.server.common.ApiException;
import com.clipsync.server.common.RateLimiter;
import com.clipsync.server.config.AppProperties;
import com.clipsync.server.security.DevicePrincipal;
import com.clipsync.server.security.Tokens;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Pairing: a logged-in device (the Mac) asks for a one-time code, shows it in a QR together with the
 * encryption key, and the phone swaps the code for its own device token. The key never reaches the server.
 */
@RestController
@RequestMapping("/api/pair")
public class PairController {

    public record StartResponse(String code, OffsetDateTime expiresAt) {}

    public record ClaimRequest(
            @NotBlank @Size(max = 100) String code,
            @NotBlank @Size(max = 100) String deviceName,
            @NotBlank @Pattern(regexp = "mac|android|web|other") String kind) {}

    public record ClaimResponse(String token, UUID deviceId) {}

    private final JdbcClient jdbc;
    private final DeviceRepository devices;
    private final AppProperties props;
    private final RateLimiter limiter;

    public PairController(JdbcClient jdbc, DeviceRepository devices, AppProperties props, RateLimiter limiter) {
        this.jdbc = jdbc;
        this.devices = devices;
        this.props = props;
        this.limiter = limiter;
    }

    @PostMapping("/start")
    public StartResponse start(@AuthenticationPrincipal DevicePrincipal me) {
        String code = Tokens.generate();
        OffsetDateTime expires = OffsetDateTime.now().plus(props.pairCodeTtl());
        jdbc.sql("INSERT INTO pair_codes (code_hash, user_id, expires_at) VALUES (:h, :uid, :exp)")
                .param("h", Tokens.hash(code)).param("uid", me.userId()).param("exp", expires).update();
        return new StartResponse(code, expires);
    }

    @PostMapping("/claim")
    @Transactional
    public ClaimResponse claim(@Valid @RequestBody ClaimRequest req, HttpServletRequest http) {
        limiter.check("claim:" + http.getRemoteAddr());
        String hash = Tokens.hash(req.code());
        // Atomic one-time use: whoever deletes the row owns the code.
        Optional<UUID> userId = jdbc.sql("SELECT user_id FROM pair_codes WHERE code_hash = :h AND expires_at > :now")
                .param("h", hash).param("now", OffsetDateTime.now())
                .query(UUID.class).optional();
        int deleted = jdbc.sql("DELETE FROM pair_codes WHERE code_hash = :h").param("h", hash).update();
        if (userId.isEmpty() || deleted != 1) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_code", "pairing code is invalid or expired");
        }
        String token = Tokens.generate();
        UUID deviceId = devices.create(userId.get(), req.deviceName(), req.kind(), Tokens.hash(token));
        return new ClaimResponse(token, deviceId);
    }
}
