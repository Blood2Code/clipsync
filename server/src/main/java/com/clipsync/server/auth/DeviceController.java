package com.clipsync.server.auth;

import com.clipsync.server.common.ApiException;
import com.clipsync.server.security.DevicePrincipal;
import com.clipsync.server.ws.ClipHub;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/devices")
public class DeviceController {
    private final DeviceRepository devices;
    private final ClipHub hub;

    public DeviceController(DeviceRepository devices, ClipHub hub) {
        this.devices = devices;
        this.hub = hub;
    }

    @GetMapping
    public List<DeviceRepository.Device> list(@AuthenticationPrincipal DevicePrincipal me) {
        return devices.list(me.userId());
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id) {
        if (!devices.delete(me.userId(), id)) {
            throw new ApiException(HttpStatus.NOT_FOUND, "not_found", "device not found");
        }
        hub.disconnectDevice(id);
    }
}
