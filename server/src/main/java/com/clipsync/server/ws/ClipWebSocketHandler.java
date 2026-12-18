package com.clipsync.server.ws;

import com.clipsync.server.auth.DeviceRepository;
import com.clipsync.server.security.DevicePrincipal;
import com.clipsync.server.security.Tokens;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ScheduledFuture;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.handler.TextWebSocketHandler;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Protocol (JSON text frames):
 *   client -> {"type":"auth","token":"..."}   must be the first frame, within 5 seconds
 *   server -> {"type":"ready"}
 *   server -> {"type":"clip","clip":{...}} | {"type":"deleted","id":"..."}   (only clips of the device's own group)
 *   server -> {"type":"group_changed","groupId":"..."}   the device was moved: fetch /api/me for the new key
 *   client -> {"type":"ping"}  server -> {"type":"pong"}   (plus protocol-level pings from the server)
 * The token travels in a frame rather than the URL so it never lands in access logs.
 */
@Component
public class ClipWebSocketHandler extends TextWebSocketHandler {
    private static final String ATTR_AUTH = "auth";
    private static final String ATTR_TIMER = "authTimer";

    private final DeviceRepository devices;
    private final ClipHub hub;
    private final TaskScheduler scheduler;
    private final JsonMapper json = JsonMapper.builder().build();

    public ClipWebSocketHandler(DeviceRepository devices, ClipHub hub, TaskScheduler scheduler) {
        this.devices = devices;
        this.hub = hub;
        this.scheduler = scheduler;
    }

    @Override
    public void afterConnectionEstablished(WebSocketSession session) {
        ScheduledFuture<?> timer = scheduler.schedule(() -> {
            if (session.getAttributes().get(ATTR_AUTH) == null) closeQuietly(session, CloseStatus.POLICY_VIOLATION);
        }, java.time.Instant.now().plusSeconds(5));
        session.getAttributes().put(ATTR_TIMER, timer);
    }

    @Override
    protected void handleTextMessage(WebSocketSession session, TextMessage message) throws Exception {
        JsonNode node;
        try {
            node = json.readTree(message.getPayload());
        } catch (Exception e) {
            session.close(CloseStatus.BAD_DATA);
            return;
        }
        String type = node.path("type").asString("");
        if (session.getAttributes().get(ATTR_AUTH) == null) {
            if (!type.equals("auth")) {
                session.close(CloseStatus.POLICY_VIOLATION);
                return;
            }
            Optional<DevicePrincipal> p = devices.findByTokenHash(Tokens.hash(node.path("token").asString("")));
            if (p.isEmpty()) {
                session.close(CloseStatus.POLICY_VIOLATION);
                return;
            }
            session.getAttributes().put(ATTR_AUTH, p.get());
            cancelTimer(session);
            hub.register(p.get().deviceId(), p.get().groupId(), session);
            devices.touch(p.get().deviceId());
            hub.sendTo(session, Map.of("type", "ready"));
            return;
        }
        if (type.equals("ping")) hub.sendTo(session, Map.of("type", "pong"));
    }

    @Override
    public void afterConnectionClosed(WebSocketSession session, CloseStatus status) {
        cancelTimer(session);
        hub.unregister(session);
    }

    private void cancelTimer(WebSocketSession session) {
        Object t = session.getAttributes().get(ATTR_TIMER);
        if (t instanceof ScheduledFuture<?> f) f.cancel(false);
    }

    private static void closeQuietly(WebSocketSession s, CloseStatus status) {
        try { s.close(status); } catch (Exception ignored) { }
    }
}
