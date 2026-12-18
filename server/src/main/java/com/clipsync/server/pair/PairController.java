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
 * Pairing: a logged-in device asks for a one-time code, shows it in a QR together with the account key, and the
 * new device swaps the code for its own device token. It joins the group of the device that started pairing.
 * The account key never reaches the server.
 */
@RestController
@RequestMapping("/api/pair")
public class PairController {

    public record StartResponse(String code, OffsetDateTime expiresAt) {}

    public record ClaimRequest(
            @NotBlank @Size(max = 100) String code,
            @NotBlank @Size(max = 100) String deviceName,
            @NotBlank @Pattern(regexp = "mac|android|web|windows|linux|other") String kind) {}

    public record ClaimResponse(String token, UUID deviceId, UUID groupId) {}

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
        jdbc.sql("INSERT INTO pair_codes (code_hash, user_id, group_id, expires_at) VALUES (:h, :uid, :gid, :exp)")
                .param("h", Tokens.hash(code)).param("uid", me.userId()).param("gid", me.groupId()).param("exp", expires).update();
        return new StartResponse(code, expires);
    }

    @PostMapping("/claim")
    @Transactional
    public ClaimResponse claim(@Valid @RequestBody ClaimRequest req, HttpServletRequest http) {
        limiter.check("claim:" + http.getRemoteAddr());
        String hash = Tokens.hash(req.code());
        // Atomic one-time use: whoever deletes the row owns the code.
        record Owner(UUID userId, UUID groupId) {}
        Optional<Owner> owner = jdbc.sql("SELECT user_id, group_id FROM pair_codes WHERE code_hash = :h AND expires_at > :now")
                .param("h", hash).param("now", OffsetDateTime.now())
                .query((rs, n) -> new Owner(rs.getObject("user_id", UUID.class), rs.getObject("group_id", UUID.class)))
                .optional();
        int deleted = jdbc.sql("DELETE FROM pair_codes WHERE code_hash = :h").param("h", hash).update();
        if (owner.isEmpty() || owner.get().groupId() == null || deleted != 1) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_code", "pairing code is invalid or expired");
        }
        String token = Tokens.generate();
        UUID deviceId = devices.create(owner.get().userId(), owner.get().groupId(), req.deviceName(), req.kind(), Tokens.hash(token));
        return new ClaimResponse(token, deviceId, owner.get().groupId());
    }
}
