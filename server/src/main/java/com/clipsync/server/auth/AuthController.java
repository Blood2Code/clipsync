package com.clipsync.server.auth;

import com.clipsync.server.common.ApiException;
import com.clipsync.server.common.RateLimiter;
import com.clipsync.server.config.AppProperties;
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
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    public record RegisterRequest(
            @NotBlank @Size(min = 3, max = 64) @Pattern(regexp = "[a-z0-9._-]+", message = "use lowercase letters, digits, . _ -") String username,
            @NotBlank @Size(min = 10, max = 72, message = "must be 10-72 characters") String password) {}

    public record LoginRequest(
            @NotBlank @Size(max = 64) String username,
            @NotBlank @Size(max = 72) String password,
            @NotBlank @Size(max = 100) String deviceName,
            @NotBlank @Pattern(regexp = "mac|android|web|other") String kind) {}

    public record TokenResponse(String token, UUID deviceId) {}

    private final UserRepository users;
    private final DeviceRepository devices;
    private final PasswordEncoder encoder;
    private final AppProperties props;
    private final RateLimiter limiter;
    /** Used to spend the same time on unknown usernames as on wrong passwords. */
    private final String dummyHash;

    public AuthController(UserRepository users, DeviceRepository devices, PasswordEncoder encoder,
                          AppProperties props, RateLimiter limiter) {
        this.users = users;
        this.devices = devices;
        this.encoder = encoder;
        this.props = props;
        this.limiter = limiter;
        this.dummyHash = encoder.encode("dummy-password-for-timing");
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, String> register(@Valid @RequestBody RegisterRequest req, HttpServletRequest http) {
        if (!props.registrationEnabled()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "registration_disabled", "registration is disabled on this server");
        }
        limiter.check("register:" + http.getRemoteAddr());
        boolean ok = users.insert(UUID.randomUUID(), req.username(), encoder.encode(req.password()));
        if (!ok) throw new ApiException(HttpStatus.CONFLICT, "username_taken", "username is already taken");
        return Map.of("username", req.username());
    }

    @PostMapping("/login")
    @Transactional
    public TokenResponse login(@Valid @RequestBody LoginRequest req, HttpServletRequest http) {
        limiter.check("login:" + http.getRemoteAddr());
        var user = users.findByUsername(req.username());
        boolean ok = encoder.matches(req.password(), user.map(UserRepository.User::passwordHash).orElse(dummyHash));
        if (user.isEmpty() || !ok) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "bad_credentials", "wrong username or password");
        }
        String token = Tokens.generate();
        UUID deviceId = devices.create(user.get().id(), req.deviceName(), req.kind(), Tokens.hash(token));
        return new TokenResponse(token, deviceId);
    }
}
