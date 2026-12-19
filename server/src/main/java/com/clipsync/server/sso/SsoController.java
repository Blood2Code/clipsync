package com.clipsync.server.sso;

import com.clipsync.server.auth.AuthController;
import com.clipsync.server.auth.DeviceRepository;
import com.clipsync.server.auth.UserRepository;
import com.clipsync.server.common.ApiException;
import com.clipsync.server.common.KeyFormat;
import com.clipsync.server.common.RateLimiter;
import com.clipsync.server.config.AppProperties;
import com.clipsync.server.group.GroupRepository;
import com.clipsync.server.security.Tokens;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Sign-in through UzDevid ID. Under /api/auth, so it is reachable without a device token. */
@RestController
@RequestMapping("/api/auth/sso")
public class SsoController {
    private static final String PLATFORMS = "mac|android|web|windows|linux|other";

    public record ExchangeRequest(@NotBlank @Size(max = 2000) String code, @NotBlank @Size(max = 500) String state) {}

    public record SsoRegisterRequest(
            @NotBlank @Size(max = 600) String ticket,
            @NotBlank @Size(max = 64) String salt,
            @NotBlank @Size(max = 64) String authKey,
            @NotBlank @Size(max = 200) String wrappedAccountKey,
            @Size(min = 1, max = 60) String groupName,
            @NotBlank @Size(max = 200) String wrappedGroupKey,
            @NotBlank @Size(max = 100) String deviceName,
            @NotBlank @Pattern(regexp = PLATFORMS) String kind) {}

    private final SsoService sso;
    private final UserRepository users;
    private final DeviceRepository devices;
    private final GroupRepository groups;
    private final PasswordEncoder encoder;
    private final AppProperties props;
    private final RateLimiter limiter;

    public SsoController(SsoService sso, UserRepository users, DeviceRepository devices, GroupRepository groups,
                         PasswordEncoder encoder, AppProperties props, RateLimiter limiter) {
        this.sso = sso; this.users = users; this.devices = devices; this.groups = groups;
        this.encoder = encoder; this.props = props; this.limiter = limiter;
    }

    @GetMapping("/config")
    public Map<String, Object> config() { return Map.of("enabled", sso.enabled()); }

    @GetMapping("/start")
    public SsoService.Start start(HttpServletRequest http) {
        limiter.check("sso-start:" + http.getRemoteAddr());
        return sso.start();
    }

    /**
     * After the redirect back. If the identity already has an account the page learns its username and salt and asks for
     * the secret; if not, it gets a ticket and asks the person to choose a secret.
     */
    @PostMapping("/exchange")
    public Map<String, Object> exchange(@Valid @RequestBody ExchangeRequest req, HttpServletRequest http) {
        limiter.check("sso-exchange:" + http.getRemoteAddr());
        String ticket = sso.exchange(req.code(), req.state());
        var linked = users.findBySsoSubject(sso.subjectOf(ticket)).filter(u -> !u.legacy());
        if (linked.isPresent()) {
            return Map.of("linked", true, "username", linked.get().username(), "ticket", ticket);
        }
        return Map.of("linked", false, "ticket", ticket);
    }

    /** First sign-in of this identity: creates the account with the keys the browser made from the chosen secret. */
    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public AuthController.TokenResponse register(@Valid @RequestBody SsoRegisterRequest req, HttpServletRequest http) {
        if (!props.registrationEnabled()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "registration_disabled", "registration is disabled on this server");
        }
        limiter.check("sso-register:" + http.getRemoteAddr());
        String subject = sso.subjectOf(req.ticket());
        KeyFormat.base64Url(req.salt(), 16, "salt");
        KeyFormat.base64Url(req.authKey(), 32, "authKey");
        KeyFormat.wrappedKey(req.wrappedAccountKey(), "wrappedAccountKey");
        KeyFormat.wrappedKey(req.wrappedGroupKey(), "wrappedGroupKey");
        if (users.findBySsoSubject(subject).isPresent()) {
            throw new ApiException(HttpStatus.CONFLICT, "already_registered", "this UzDevid ID already has an account: sign in instead");
        }
        UUID userId = UUID.randomUUID();
        String hash = encoder.encode(req.authKey());
        boolean created = false;
        for (int attempt = 0; attempt < 5 && !created; attempt++) {
            // a random name, not derived from the identity; "uzd-" is reserved, so only another SSO account can collide
            String username = "uzd-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
            created = users.insertSso(userId, username, hash, req.salt(), req.wrappedAccountKey(), subject);
        }
        if (!created) {
            throw new ApiException(HttpStatus.CONFLICT, "already_registered", "this UzDevid ID already has an account: sign in instead");
        }
        UUID groupId = groups.create(userId, req.groupName() == null ? "Default" : req.groupName(), req.wrappedGroupKey());
        String token = Tokens.generate();
        UUID deviceId = devices.create(userId, groupId, req.deviceName(), req.kind(), Tokens.hash(token));
        return new AuthController.TokenResponse(token, deviceId, groupId);
    }
}
