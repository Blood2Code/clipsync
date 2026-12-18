package com.clipsync.server.me;

import com.clipsync.server.auth.UserRepository;
import com.clipsync.server.common.ApiException;
import com.clipsync.server.group.GroupRepository;
import com.clipsync.server.security.DevicePrincipal;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * What a device needs to unwrap its keys: the account key wrapped with the password-derived key (useful only
 * after a password login) and the wrapped key of the device's own group. Keys of other groups are never served.
 */
@RestController
@RequestMapping("/api/me")
public class MeController {
    private final UserRepository users;
    private final GroupRepository groups;

    public MeController(UserRepository users, GroupRepository groups) {
        this.users = users;
        this.groups = groups;
    }

    @GetMapping
    public Map<String, Object> me(@AuthenticationPrincipal DevicePrincipal me) {
        var user = users.findById(me.userId()).orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "unauthorized", "unknown user"));
        var group = groups.key(me.userId(), me.groupId()).orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "unauthorized", "unknown group"));
        return Map.of(
                "username", user.username(),
                "deviceId", me.deviceId(),
                "kind", me.kind(),
                "salt", user.salt(),
                "wrappedAccountKey", user.wrappedAccountKey(),
                "group", Map.of("id", (UUID) group.id(), "name", group.name(), "wrappedKey", group.wrappedKey()));
    }
}
