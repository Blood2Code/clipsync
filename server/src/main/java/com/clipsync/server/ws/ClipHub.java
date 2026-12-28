package com.clipsync.server.ws;

import com.clipsync.server.clip.ClipRepository;
import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.PingMessage;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.handler.ConcurrentWebSocketSessionDecorator;
import tools.jackson.databind.json.JsonMapper;

/** Tracks authenticated WebSocket sessions and fans out events to the owner's devices. */
@Component
public class ClipHub {
    private static final Logger log = LoggerFactory.getLogger(ClipHub.class);

    private static final class Conn {
        final UUID deviceId;
        final WebSocketSession session;
        volatile UUID groupId;

        Conn(UUID deviceId, UUID groupId, WebSocketSession session) {
            this.deviceId = deviceId;
            this.groupId = groupId;
            this.session = session;
        }
    }

    private final Map<String, Conn> conns = new ConcurrentHashMap<>();
    private final JsonMapper json = JsonMapper.builder().build();

    public void register(UUID deviceId, UUID groupId, WebSocketSession raw) {
        // sends may come from the HTTP threads and the scheduler at once
        var safe = new ConcurrentWebSocketSessionDecorator(raw, 5_000, 256 * 1024);
        conns.put(raw.getId(), new Conn(deviceId, groupId, safe));
    }

    public void unregister(WebSocketSession session) {
        conns.remove(session.getId());
    }

    public void publishClip(UUID groupId, UUID originDevice, ClipRepository.Clip clip) {
        send(groupId, originDevice, Map.of("type", "clip", "clip", clip));
    }

    public void publishDeleted(UUID groupId, UUID clipId) {
        send(groupId, null, Map.of("type", "deleted", "id", clipId));
    }

    /** A device was moved to another group: route to the new one from now on and tell the device to fetch its key. */
    public void moveDevice(UUID deviceId, UUID groupId) {
        for (Conn c : conns.values()) {
            if (c.deviceId.equals(deviceId)) {
                c.groupId = groupId;
                trySend(c, json.writeValueAsString(Map.of("type", "group_changed", "groupId", groupId)));
            }
        }
    }

    /** The group key was replaced: every connected device of the group fetches the new one. */
    public void groupKeyChanged(UUID groupId) {
        String text = json.writeValueAsString(Map.of("type", "group_changed", "groupId", groupId));
        for (Conn c : conns.values()) {
            if (c.groupId.equals(groupId)) trySend(c, text);
        }
    }

    public void disconnectDevice(UUID deviceId) {
        conns.values().stream().filter(c -> c.deviceId.equals(deviceId)).forEach(c -> close(c, CloseStatus.POLICY_VIOLATION));
    }

    public void sendTo(WebSocketSession raw, Map<String, Object> message) {
        Conn c = conns.get(raw.getId());
        if (c != null) trySend(c, json.writeValueAsString(message));
    }

    private void send(UUID groupId, UUID exceptDevice, Map<String, Object> message) {
        String text = json.writeValueAsString(message);
        for (Conn c : conns.values()) {
            if (c.groupId.equals(groupId) && !c.deviceId.equals(exceptDevice)) trySend(c, text);
        }
    }

    private void trySend(Conn c, String text) {
        try {
            c.session.sendMessage(new TextMessage(text));
        } catch (Exception e) {
            log.debug("closing ws {} after send failure: {}", c.session.getId(), e.toString());
            close(c, CloseStatus.SESSION_NOT_RELIABLE);
        }
    }

    private void close(Conn c, CloseStatus status) {
        conns.remove(c.session.getId());
        try { c.session.close(status); } catch (IOException ignored) { }
    }

    @Scheduled(fixedRate = 25_000)
    void pingAll() {
        for (Conn c : conns.values()) {
            try {
                c.session.sendMessage(new PingMessage());
            } catch (Exception e) {
                close(c, CloseStatus.SESSION_NOT_RELIABLE);
            }
        }
    }
}
