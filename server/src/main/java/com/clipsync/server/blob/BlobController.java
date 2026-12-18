package com.clipsync.server.blob;

import com.clipsync.server.common.ApiException;
import com.clipsync.server.config.AppProperties;
import com.clipsync.server.security.DevicePrincipal;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.UUID;
import org.springframework.core.io.FileSystemResource;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Encrypted binary objects. The body is raw bytes (no base64, no JSON): an image goes over the wire as exactly the
 * ciphertext the client made. The clip that announces it (a normal encrypted clip) carries the blob id.
 */
@RestController
@RequestMapping("/api/blobs")
public class BlobController {
    /** magic "CSB1" + 16-byte salt + at least one chunk's tag */
    private static final int MIN_SIZE = 4 + 16 + 16;

    /** Uploads in flight per account: bounds the disk used by bodies that are still arriving. */
    private static final int MAX_PARALLEL_UPLOADS = 4;
    private final ConcurrentHashMap<UUID, Semaphore> inFlight = new ConcurrentHashMap<>();
    /** One lock per account (the account quota spans its groups) so "check the quota" and "claim the id" cannot interleave. */
    private final ConcurrentHashMap<UUID, Object> quotaLocks = new ConcurrentHashMap<>();

    private final BlobRepository blobs;
    private final BlobStore store;
    private final AppProperties props;

    public BlobController(BlobRepository blobs, BlobStore store, AppProperties props) {
        this.blobs = blobs;
        this.store = store;
        this.props = props;
    }

    @PutMapping(value = "/{id}", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public ResponseEntity<Map<String, Object>> upload(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id,
                                                     HttpServletRequest request) throws IOException {
        var existing = blobs.find(id);
        if (existing.isPresent()) {
            if (!existing.get().groupId().equals(me.groupId())) throw notFound();
            return ResponseEntity.ok(Map.of("id", id, "duplicate", true)); // a retry after a lost response
        }
        Semaphore slots = inFlight.computeIfAbsent(me.userId(), u -> new Semaphore(MAX_PARALLEL_UPLOADS));
        if (!slots.tryAcquire()) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "too_many_uploads", "too many uploads at once; try again in a moment");
        }
        Path tmp = null;
        try {
            try {
                tmp = store.receive(id, request.getInputStream(), props.maxBlobBytes());
            } catch (BlobStore.TooLarge e) {
                throw new ApiException(HttpStatus.CONTENT_TOO_LARGE, "blob_too_large", "image is too large (limit " + props.maxBlobBytes() + " bytes)");
            }
            long size = Files.size(tmp);
            if (size < MIN_SIZE) {
                store.discard(tmp);
                throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_blob", "not an encrypted blob");
            }
            boolean claimed;
            synchronized (quotaLocks.computeIfAbsent(me.userId(), u -> new Object())) {
                if (blobs.usedBytes(me.groupId()) + size > props.groupBlobQuotaBytes()
                        || blobs.usedBytesByUser(me.groupId()) + size > props.userBlobQuotaBytes()) {
                    store.discard(tmp);
                    throw new ApiException(HttpStatus.CONTENT_TOO_LARGE, "quota_exceeded", "image storage is full; old images are removed after " + props.retention());
                }
                // claim the id while holding the lock; the file is published right after
                try {
                    claimed = blobs.insert(id, me.groupId(), me.deviceId(), size);
                } catch (org.springframework.dao.DataIntegrityViolationException e) {
                    throw notFound(); // the group was deleted while the body was arriving
                }
            }
            if (!claimed) {
                store.discard(tmp);
                var winner = blobs.find(id);
                if (winner.isEmpty() || !winner.get().groupId().equals(me.groupId())) throw notFound();
                return ResponseEntity.ok(Map.of("id", id, "duplicate", true));
            }
            return publish(me, id, tmp, size);
        } finally {
            if (tmp != null) store.discard(tmp); // no-op once the file was moved into place
            slots.release();
        }
    }

    private ResponseEntity<Map<String, Object>> publish(DevicePrincipal me, UUID id, Path tmp, long size) throws IOException {
        try {
            store.commit(tmp, id);
        } catch (IOException e) {
            blobs.delete(me.groupId(), id);
            store.discard(tmp);
            throw e;
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("id", id, "size", size));
    }

    @GetMapping("/{id}")
    public ResponseEntity<FileSystemResource> download(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id) {
        var blob = blobs.find(id).filter(b -> b.groupId().equals(me.groupId())).orElseThrow(BlobController::notFound);
        Path file = store.path(blob.id());
        if (!Files.isRegularFile(file)) throw notFound();
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .contentLength(blob.size())
                .cacheControl(CacheControl.noStore())
                .body(new FileSystemResource(file));
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id) {
        if (!blobs.delete(me.groupId(), id)) throw notFound();
        store.delete(id);
    }

    private static ApiException notFound() {
        return new ApiException(HttpStatus.NOT_FOUND, "not_found", "image not found");
    }
}
