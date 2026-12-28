package com.clipsync.server.group;

import com.clipsync.server.auth.DeviceRepository;
import com.clipsync.server.common.ApiException;
import com.clipsync.server.common.KeyFormat;
import com.clipsync.server.security.DevicePrincipal;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** A group is a shared clipboard: its devices see each other's clips and nobody else's. */
@RestController
@RequestMapping("/api/groups")
public class GroupController {
    static final int MAX_GROUPS = 20;

    public record GroupView(UUID id, String name, OffsetDateTime createdAt, List<UUID> deviceIds) {}

    public record CreateRequest(@NotBlank @Size(max = 60) String name, @NotBlank @Size(max = 200) String wrappedKey) {}

    public record RotateRequest(@NotBlank @Size(max = 200) String wrappedKey) {}

    public record RenameRequest(@NotBlank @Size(max = 60) String name) {}

    private final GroupRepository groups;
    private final DeviceRepository devices;
    private final com.clipsync.server.clip.ClipRepository clips;
    private final com.clipsync.server.ws.ClipHub hub;

    private final com.clipsync.server.blob.BlobRepository blobs;
    private final com.clipsync.server.blob.BlobStore blobStore;

    public GroupController(GroupRepository groups, DeviceRepository devices,
                           com.clipsync.server.blob.BlobRepository blobs, com.clipsync.server.blob.BlobStore blobStore,
                           com.clipsync.server.clip.ClipRepository clips, com.clipsync.server.ws.ClipHub hub) {
        this.clips = clips;
        this.hub = hub;
        this.blobs = blobs;
        this.blobStore = blobStore;
        this.groups = groups;
        this.devices = devices;
    }

    @GetMapping
    public List<GroupView> list(@AuthenticationPrincipal DevicePrincipal me) {
        Map<UUID, List<UUID>> byGroup = devices.list(me.userId()).stream().collect(
                Collectors.groupingBy(DeviceRepository.Device::groupId,
                        Collectors.mapping(DeviceRepository.Device::id, Collectors.toList())));
        return groups.list(me.userId()).stream()
                .map(g -> new GroupView(g.id(), g.name(), g.createdAt(), byGroup.getOrDefault(g.id(), List.of())))
                .toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> create(@AuthenticationPrincipal DevicePrincipal me, @Valid @RequestBody CreateRequest req) {
        KeyFormat.wrappedKey(req.wrappedKey(), "wrappedKey");
        if (groups.count(me.userId()) >= MAX_GROUPS) {
            throw new ApiException(HttpStatus.CONFLICT, "too_many_groups", "at most " + MAX_GROUPS + " groups");
        }
        UUID id = groups.create(me.userId(), req.name(), req.wrappedKey());
        return Map.of("id", id, "name", req.name());
    }

    @PatchMapping("/{id}")
    public Map<String, Object> rename(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id,
                                      @Valid @RequestBody RenameRequest req) {
        if (!groups.rename(me.userId(), id, req.name())) throw notFound();
        return Map.of("id", id, "name", req.name());
    }

    /**
     * Replaces the group's key. The caller generates a new random key and wraps it with the account key; the server
     * stores it and tells the group's connected devices to fetch it. Clips and files of the group were encrypted with the
     * old key, so they are removed. A device that was removed (or moved away) earlier has no token any more and never
     * gets the new key: it can no longer join this group's direct sync either.
     */
    @PostMapping("/{id}/rotate")
    @Transactional
    public Map<String, Object> rotate(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id,
                                      @Valid @RequestBody RotateRequest req) {
        KeyFormat.wrappedKey(req.wrappedKey(), "wrappedKey");
        if (!groups.rewrap(me.userId(), id, req.wrappedKey())) throw notFound();
        var orphaned = blobs.idsOfGroup(id);
        blobs.deleteAll(orphaned);
        int removed = clips.deleteAllOfGroup(id);
        // files and the notification only once the new key is really stored
        org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                new org.springframework.transaction.support.TransactionSynchronization() {
                    @Override public void afterCommit() {
                        orphaned.forEach(blobStore::delete);
                        hub.groupKeyChanged(id);
                    }
                });
        return Map.of("id", id, "clipsRemoved", removed);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id) {
        if (!groups.exists(me.userId(), id)) throw notFound();
        if (groups.deviceCount(id) > 0) {
            throw new ApiException(HttpStatus.CONFLICT, "group_not_empty", "move its devices to another group first");
        }
        if (groups.count(me.userId()) <= 1) {
            throw new ApiException(HttpStatus.CONFLICT, "last_group", "an account needs at least one group");
        }
        var orphaned = blobs.idsOfGroup(id); // the rows go with the group (cascade); the files must follow
        groups.delete(me.userId(), id);
        orphaned.forEach(blobStore::delete);
    }

    private static ApiException notFound() {
        return new ApiException(HttpStatus.NOT_FOUND, "not_found", "group not found");
    }
}
