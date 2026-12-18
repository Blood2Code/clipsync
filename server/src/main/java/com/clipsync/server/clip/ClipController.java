package com.clipsync.server.clip;

import com.clipsync.server.common.ApiException;
import com.clipsync.server.config.AppProperties;
import com.clipsync.server.security.DevicePrincipal;
import com.clipsync.server.ws.ClipHub;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/clips")
public class ClipController {

    /** {@code groupId} is optional: the group whose key encrypted the payload. A client that moved groups while
     *  it still held the old key gets 409 instead of posting a clip nobody can decrypt. */
    public record CreateClipRequest(@NotNull UUID id, @NotBlank String payload, @NotNull OffsetDateTime createdAt, UUID groupId) {}

    /** AES-GCM overhead: 12-byte nonce + 16-byte tag. */
    private static final int MIN_DECODED = 12 + 16;

    private final ClipRepository clips;
    private final ClipHub hub;
    private final AppProperties props;

    public ClipController(ClipRepository clips, ClipHub hub, AppProperties props) {
        this.clips = clips;
        this.hub = hub;
        this.props = props;
    }

    @PostMapping
    @Transactional
    public ResponseEntity<Map<String, Object>> create(@AuthenticationPrincipal DevicePrincipal me,
                                                      @Valid @RequestBody CreateClipRequest req) {
        if (req.payload().length() > props.maxPayloadBytes()) {
            throw new ApiException(HttpStatus.CONTENT_TOO_LARGE, "payload_too_large",
                    "clip is too large (limit " + props.maxPayloadBytes() + " bytes)");
        }
        if (req.groupId() != null && !req.groupId().equals(me.groupId())) {
            throw new ApiException(HttpStatus.CONFLICT, "wrong_group",
                    "this device is in another group now; fetch /api/me for the current key");
        }
        validatePayload(req.payload());
        boolean created = clips.insert(me.userId(), me.groupId(), me.deviceId(), req.id(), req.payload(), req.createdAt());
        if (created) {
            clips.trim(me.groupId(), props.historyLimit());
            hub.publishClip(me.groupId(), me.deviceId(),
                    new ClipRepository.Clip(req.id(), req.payload(), req.createdAt(), me.deviceId()));
        }
        return ResponseEntity.status(created ? HttpStatus.CREATED : HttpStatus.OK)
                .body(Map.of("id", req.id(), "duplicate", !created));
    }

    @GetMapping
    public List<ClipRepository.Clip> list(@AuthenticationPrincipal DevicePrincipal me,
                                          @RequestParam(defaultValue = "50") int limit) {
        int capped = Math.max(1, Math.min(limit, props.historyLimit()));
        return clips.list(me.groupId(), capped);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@AuthenticationPrincipal DevicePrincipal me, @PathVariable UUID id) {
        if (!clips.delete(me.groupId(), id)) {
            throw new ApiException(HttpStatus.NOT_FOUND, "not_found", "clip not found");
        }
        hub.publishDeleted(me.groupId(), id);
    }

    /** The server cannot read clips, but it can refuse anything that is not shaped like nonce||ciphertext||tag. */
    private static void validatePayload(String payload) {
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(payload);
        } catch (IllegalArgumentException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_payload", "payload must be standard base64");
        }
        if (raw.length < MIN_DECODED) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_payload",
                    "payload is too short to be AES-256-GCM output");
        }
    }
}
