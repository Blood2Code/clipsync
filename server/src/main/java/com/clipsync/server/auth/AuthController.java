package com.clipsync.server.auth;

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
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Account protocol (v2). The password never leaves the client. The client runs Argon2id over it (salt from
 * {@code prelogin}) and splits the result into an {@code authKey}, which proves identity to this server, and a
 * key-encryption key, which stays on the client and unwraps the account key returned by {@code /api/me}.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {
    public static final String KDF = "argon2id";
    public static final int KDF_MEMORY_KIB = 65536;
    public static final int KDF_ITERATIONS = 3;
    public static final int KDF_PARALLELISM = 1;
    private static final String PLATFORMS = "mac|android|web|windows|linux|other";

    public record RegisterRequest(
            @NotBlank @Size(min = 3, max = 64) @Pattern(regexp = "[a-z0-9._-]+", message = "use lowercase letters, digits, . _ -") String username,
            @NotBlank @Size(max = 64) String salt,
            @NotBlank @Size(max = 64) String authKey,
            @NotBlank @Size(max = 200) String wrappedAccountKey,
            @Size(min = 1, max = 60) String groupName,
            @NotBlank @Size(max = 200) String wrappedGroupKey,
            @NotBlank @Size(max = 100) String deviceName,
            @NotBlank @Pattern(regexp = PLATFORMS) String kind) {}

    public record LoginRequest(
            @NotBlank @Size(max = 64) String username,
            @NotBlank @Size(max = 64) String authKey,
            @NotBlank @Size(max = 100) String deviceName,
            @NotBlank @Pattern(regexp = PLATFORMS) String kind) {}

    public record TokenResponse(String token, UUID deviceId, UUID groupId) {}

    private final UserRepository users;
    private final DeviceRepository devices;
    private final GroupRepository groups;
    private final PasswordEncoder encoder;
    private final AppProperties props;
    private final RateLimiter limiter;
    /** Used to spend the same time on unknown usernames as on wrong passwords. */
    private final String dummyHash;
    private final byte[] pepper;

    public AuthController(UserRepository users, DeviceRepository devices, GroupRepository groups,
                          PasswordEncoder encoder, AppProperties props, RateLimiter limiter) {
        this.users = users;
        this.devices = devices;
        this.groups = groups;
        this.encoder = encoder;
        this.props = props;
        this.limiter = limiter;
        this.dummyHash = encoder.encode("dummy-auth-key-for-timing");
        byte[] p = props.saltPepper().isBlank() ? null : props.saltPepper().getBytes(StandardCharsets.UTF_8);
        if (p == null) { p = new byte[32]; new SecureRandom().nextBytes(p); }
        this.pepper = p;
    }

    /** Where the client finds the KDF salt before it can log in. Unknown users get a stable fake salt. */
    @GetMapping("/prelogin")
    public Map<String, Object> prelogin(@RequestParam @Size(max = 64) String username, HttpServletRequest http) {
        limiter.check("prelogin:" + http.getRemoteAddr());
        String salt = users.findByUsername(username).filter(u -> !u.legacy()).map(UserRepository.User::salt)
                .orElseGet(() -> fakeSalt(username));
        return Map.of("salt", salt, "kdf", KDF, "memoryKiB", KDF_MEMORY_KIB, "iterations", KDF_ITERATIONS,
                "parallelism", KDF_PARALLELISM);
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public TokenResponse register(@Valid @RequestBody RegisterRequest req, HttpServletRequest http) {
        if (!props.registrationEnabled()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "registration_disabled", "registration is disabled on this server");
        }
        limiter.check("register:" + http.getRemoteAddr());
        if (req.username().startsWith("uzd-")) { // the SSO namespace: nobody can squat a name an SSO account will get
            throw new ApiException(HttpStatus.BAD_REQUEST, "username_reserved", "usernames starting with uzd- are reserved");
        }
        KeyFormat.base64Url(req.salt(), 16, "salt");
        KeyFormat.base64Url(req.authKey(), 32, "authKey");
        KeyFormat.wrappedKey(req.wrappedAccountKey(), "wrappedAccountKey");
        KeyFormat.wrappedKey(req.wrappedGroupKey(), "wrappedGroupKey");

        UUID userId = UUID.randomUUID();
        if (!users.insert(userId, req.username(), encoder.encode(req.authKey()), req.salt(), req.wrappedAccountKey())) {
            throw new ApiException(HttpStatus.CONFLICT, "username_taken", "username is already taken");
        }
        UUID groupId = groups.create(userId, req.groupName() == null ? "Default" : req.groupName(), req.wrappedGroupKey());
        String token = Tokens.generate();
        UUID deviceId = devices.create(userId, groupId, req.deviceName(), req.kind(), Tokens.hash(token));
        return new TokenResponse(token, deviceId, groupId);
    }

    @PostMapping("/login")
    @Transactional
    public TokenResponse login(@Valid @RequestBody LoginRequest req, HttpServletRequest http) {
        limiter.check("login:" + http.getRemoteAddr());
        var user = users.findByUsername(req.username()).filter(u -> !u.legacy());
        boolean ok = encoder.matches(req.authKey(), user.map(UserRepository.User::passwordHash).orElse(dummyHash));
        if (user.isEmpty() || !ok) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "bad_credentials", "wrong username or password");
        }
        UUID groupId = groups.first(user.get().id())
                .orElseThrow(() -> new ApiException(HttpStatus.CONFLICT, "no_group", "the account has no group"));
        String token = Tokens.generate();
        UUID deviceId = devices.create(user.get().id(), groupId, req.deviceName(), req.kind(), Tokens.hash(token));
        return new TokenResponse(token, deviceId, groupId);
    }

    private String fakeSalt(String username) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pepper, "HmacSHA256"));
            byte[] h = mac.doFinal(username.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(h, 16));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
