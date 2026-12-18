package com.clipsync.server.auth;

import com.clipsync.server.common.ApiException;
import com.clipsync.server.group.GroupRepository;
import com.clipsync.server.security.DevicePrincipal;
import com.clipsync.server.ws.ClipHub;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/devices")
public class DeviceController {
    public record MoveRequest(@NotNull UUID groupId) {}

    public record RenameRequest(@NotBlank @Size(max = 100) String name) {}

    private final DeviceRepository devices;
    private final GroupRepository groups;
    private final ClipHub hub;

    public DeviceController(DeviceRepository devices, GroupRepository groups, ClipHub hub) {
        this.devices = devices;
        this.groups = groups;
        this.hub = hub;
    }

    @GetMapping
    public List<DeviceRepository.Device> list(@AuthenticationPrincipal DevicePrincipal me) {
        return devices.list(me.userId());
    }

    @PatchMapping("/{id}")
    public Map<String, Object> rename(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id,
                                      @Valid @RequestBody RenameRequest req) {
        if (!devices.rename(me.userId(), id, req.name())) throw notFound();
        return Map.of("id", id, "name", req.name());
    }

    /** Moves a device into another group. The device is told over its WebSocket and fetches its new key. */
    @PutMapping("/{id}/group")
    public Map<String, Object> move(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id,
                                    @Valid @RequestBody MoveRequest req) {
        if (!groups.exists(me.userId(), req.groupId())) {
            throw new ApiException(HttpStatus.NOT_FOUND, "not_found", "group not found");
        }
        if (!devices.setGroup(me.userId(), id, req.groupId())) throw notFound();
        hub.moveDevice(id, req.groupId());
        return Map.of("id", id, "groupId", req.groupId());
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id) {
        if (!devices.delete(me.userId(), id)) throw notFound();
        hub.disconnectDevice(id);
    }

    private static ApiException notFound() {
        return new ApiException(HttpStatus.NOT_FOUND, "not_found", "device not found");
    }
}
