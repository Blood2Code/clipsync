package com.clipsync.server;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.net.http.WebSocket;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Thin HTTP/WebSocket client helpers shared by the integration tests. */
public abstract class ApiTestSupport {
    protected static final JsonMapper JSON = JsonMapper.builder().build();
    protected final HttpClient http = HttpClient.newHttpClient();

    protected abstract int port();

    protected record Resp(int status, JsonNode body) {}

    protected Resp call(String method, String path, String token, Object body) throws Exception {
        var b = HttpRequest.newBuilder(URI.create("http://localhost:" + port() + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        if (body != null) b.header("Content-Type", "application/json");
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)));
        HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        JsonNode node = r.body().isBlank() ? JSON.nullNode() : JSON.readTree(r.body());
        return new Resp(r.statusCode(), node);
    }

    protected String register(String username, String password) throws Exception {
        Resp r = call("POST", "/api/auth/register", null, Map.of("username", username, "password", password));
        if (r.status() != 201) throw new AssertionError("register failed: " + r);
        return username;
    }

    protected String login(String username, String password, String kind) throws Exception {
        Resp r = call("POST", "/api/auth/login", null,
                Map.of("username", username, "password", password, "deviceName", kind + "-test", "kind", kind));
        if (r.status() != 200) throw new AssertionError("login failed: " + r);
        return r.body().get("token").asString();
    }

    protected static String fakePayload() {
        byte[] b = new byte[12 + 5 + 16];
        new SecureRandom().nextBytes(b);
        return Base64.getEncoder().encodeToString(b);
    }

    protected Resp postClip(String token, UUID id, String payload) throws Exception {
        return call("POST", "/api/clips", token,
                Map.of("id", id.toString(), "payload", payload, "createdAt", java.time.OffsetDateTime.now().toString()));
    }

    protected static final class WsClient implements WebSocket.Listener {
        final BlockingQueue<String> messages = new LinkedBlockingQueue<>();
        final AtomicReference<Integer> closeCode = new AtomicReference<>();
        WebSocket socket;
        private final StringBuilder buf = new StringBuilder();

        @Override
        public CompletionStage<?> onText(WebSocket ws, CharSequence data, boolean last) {
            buf.append(data);
            if (last) { messages.add(buf.toString()); buf.setLength(0); }
            ws.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onPing(WebSocket ws, ByteBuffer m) { ws.request(1); return WebSocket.Listener.super.onPing(ws, m); }

        @Override
        public CompletionStage<?> onClose(WebSocket ws, int code, String reason) { closeCode.set(code); return null; }

        String next() throws InterruptedException { return messages.poll(5, TimeUnit.SECONDS); }
    }

    protected WsClient connectWs() throws Exception {
        WsClient c = new WsClient();
        c.socket = http.newWebSocketBuilder()
                .buildAsync(URI.create("ws://localhost:" + port() + "/ws"), c).get(5, TimeUnit.SECONDS);
        c.socket.request(1);
        return c;
    }
}
