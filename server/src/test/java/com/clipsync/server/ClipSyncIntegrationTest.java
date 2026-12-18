package com.clipsync.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;

@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ClipSyncIntegrationTest extends ApiTestSupport {
    @LocalServerPort int port;
    @Autowired JdbcClient jdbc;

    @Override protected int port() { return port; }

    private static String unique(String p) { return p + UUID.randomUUID().toString().substring(0, 8); }

    @Test
    void registerLoginAndDuplicateUsername() throws Exception {
        String u = unique("alice");
        register(u, "correct-horse-battery");
        assertThat(call("POST", "/api/auth/register", null, registerBody(u, "another-long-pass")).status()).isEqualTo(409);
        assertThat(call("POST", "/api/auth/login", null,
                Map.of("username", u, "authKey", authKeyFor("wrong-password!"), "deviceName", "x", "kind", "mac")).status())
                .isEqualTo(401);
        assertThat(call("POST", "/api/auth/login", null,
                Map.of("username", "nobody-here", "authKey", authKeyFor("wrong-password!"), "deviceName", "x", "kind", "mac")).status())
                .isEqualTo(401);
        assertThat(login(u, "correct-horse-battery", "mac")).isNotBlank();
    }

    @Test
    void malformedKeyMaterialIsRejected() throws Exception {
        Map<String, Object> ok = registerBody(unique("bob"), "correct-horse-battery");
        for (String field : new String[] {"salt", "authKey", "wrappedAccountKey", "wrappedGroupKey"}) {
            var bad = new java.util.HashMap<>(ok);
            bad.put(field, "AAAA");
            assertThat(call("POST", "/api/auth/register", null, bad).status()).as(field).isEqualTo(400);
        }
        var oldStyle = Map.of("username", unique("old"), "password", "correct-horse-battery");
        assertThat(call("POST", "/api/auth/register", null, oldStyle).status()).isEqualTo(400);
    }

    @Test
    void preloginGivesTheSameSaltEveryTimeAndHidesWhichUsersExist() throws Exception {
        String u = register(unique("salt"), "correct-horse-battery");
        Resp known = call("GET", "/api/auth/prelogin?username=" + u, null, null);
        assertThat(known.status()).isEqualTo(200);
        assertThat(known.body().get("kdf").asString()).isEqualTo("argon2id");
        assertThat(known.body().get("memoryKiB").asInt()).isEqualTo(65536);
        Resp ghost1 = call("GET", "/api/auth/prelogin?username=nobody-" + u, null, null);
        Resp ghost2 = call("GET", "/api/auth/prelogin?username=nobody-" + u, null, null);
        assertThat(ghost1.body().get("salt").asString()).isEqualTo(ghost2.body().get("salt").asString());
        assertThat(ghost1.body().get("salt").asString()).hasSize(22).isNotEqualTo(known.body().get("salt").asString());
    }

    @Test
    void windowsAndLinuxAreKnownPlatforms() throws Exception {
        String u = register(unique("plat"), "correct-horse-battery");
        String w = login(u, "correct-horse-battery", "windows");
        login(u, "correct-horse-battery", "linux");
        boolean seen = false;
        for (JsonNode d : call("GET", "/api/devices", w, null).body()) seen |= d.get("kind").asString().equals("windows");
        assertThat(seen).isTrue();
    }

    @Test
    void tokensAreStoredOnlyAsHashes() throws Exception {
        String u = register(unique("hash"), "correct-horse-battery");
        String token = login(u, "correct-horse-battery", "web");
        long plain = jdbc.sql("SELECT count(*) FROM devices WHERE token_hash = :t").param("t", token).query(Long.class).single();
        assertThat(plain).isZero();
        long hashed = jdbc.sql("SELECT count(*) FROM devices WHERE token_hash = :t")
                .param("t", com.clipsync.server.security.Tokens.hash(token)).query(Long.class).single();
        assertThat(hashed).isEqualTo(1);
    }

    @Test
    void clipsRequireAuth() throws Exception {
        assertThat(call("GET", "/api/clips", null, null).status()).isEqualTo(401);
        assertThat(call("GET", "/api/clips", "garbage", null).status()).isEqualTo(401);
    }

    @Test
    void clipLifecycleAndIdempotency() throws Exception {
        String u = register(unique("clip"), "correct-horse-battery");
        String t = login(u, "correct-horse-battery", "mac");
        UUID id = UUID.randomUUID();
        String payload = fakePayload();

        Resp first = postClip(t, id, payload);
        assertThat(first.status()).isEqualTo(201);
        Resp again = postClip(t, id, payload);
        assertThat(again.status()).isEqualTo(200);
        assertThat(again.body().get("duplicate").asBoolean()).isTrue();

        Resp list = call("GET", "/api/clips?limit=50", t, null);
        assertThat(list.body().size()).isEqualTo(1);
        assertThat(list.body().get(0).get("payload").asString()).isEqualTo(payload);

        assertThat(call("DELETE", "/api/clips/" + id, t, null).status()).isEqualTo(204);
        assertThat(call("DELETE", "/api/clips/" + id, t, null).status()).isEqualTo(404);
        assertThat(call("GET", "/api/clips", t, null).body().size()).isZero();
    }

    @Test
    void clipsAreIsolatedBetweenUsers() throws Exception {
        String a = login(register(unique("usera"), "correct-horse-battery"), "correct-horse-battery", "mac");
        String b = login(register(unique("userb"), "correct-horse-battery"), "correct-horse-battery", "mac");
        UUID id = UUID.randomUUID();
        postClip(a, id, fakePayload());
        assertThat(call("GET", "/api/clips", b, null).body().size()).isZero();
        assertThat(call("DELETE", "/api/clips/" + id, b, null).status()).isEqualTo(404);
    }

    @Test
    void rejectsBadPayloads() throws Exception {
        String t = login(register(unique("bad"), "correct-horse-battery"), "correct-horse-battery", "mac");
        assertThat(postClip(t, UUID.randomUUID(), "not base64 !!!").status()).isEqualTo(400);
        assertThat(postClip(t, UUID.randomUUID(), "QUJD").status()).isEqualTo(400); // too short for nonce+tag
        Resp big = postClip(t, UUID.randomUUID(), "A".repeat(20_001));
        assertThat(big.status()).isEqualTo(413);
        assertThat(big.body().get("message").asString()).contains("too large");
        assertThat(call("POST", "/api/clips", t, Map.of("id", "nope", "payload", fakePayload(),
                "createdAt", OffsetDateTime.now().toString())).status()).isEqualTo(400);
    }

    @Test
    void historyKeepsOnlyNewest50() throws Exception {
        String t = login(register(unique("hist"), "correct-horse-battery"), "correct-horse-battery", "mac");
        UUID last = null;
        for (int i = 0; i < 55; i++) {
            last = UUID.randomUUID();
            assertThat(postClip(t, last, fakePayload()).status()).isEqualTo(201);
        }
        JsonNode list = call("GET", "/api/clips?limit=500", t, null).body();
        assertThat(list.size()).isEqualTo(50);
        assertThat(list.get(0).get("id").asString()).isEqualTo(last.toString());
    }

    @Test
    void pairingFlowIsOneTimeAndExpires() throws Exception {
        String u = register(unique("pair"), "correct-horse-battery");
        String mac = login(u, "correct-horse-battery", "mac");

        String code = call("POST", "/api/pair/start", mac, null).body().get("code").asString();
        Resp claim = call("POST", "/api/pair/claim", null, Map.of("code", code, "deviceName", "Pixel", "kind", "android"));
        assertThat(claim.status()).isEqualTo(200);
        String phone = claim.body().get("token").asString();

        // phone token belongs to the same user
        UUID id = UUID.randomUUID();
        assertThat(postClip(phone, id, fakePayload()).status()).isEqualTo(201);
        assertThat(call("GET", "/api/clips", mac, null).body().size()).isEqualTo(1);

        // one-time
        assertThat(call("POST", "/api/pair/claim", null, Map.of("code", code, "deviceName", "X", "kind", "android")).status())
                .isEqualTo(400);

        // expiry
        String code2 = call("POST", "/api/pair/start", mac, null).body().get("code").asString();
        jdbc.sql("UPDATE pair_codes SET expires_at = :t").param("t", OffsetDateTime.now().minusMinutes(1)).update();
        assertThat(call("POST", "/api/pair/claim", null, Map.of("code", code2, "deviceName", "X", "kind", "android")).status())
                .isEqualTo(400);

        // start requires auth
        assertThat(call("POST", "/api/pair/start", null, null).status()).isEqualTo(401);
    }

    @Test
    void revokedDeviceLosesAccess() throws Exception {
        String u = register(unique("revoke"), "correct-horse-battery");
        String mac = login(u, "correct-horse-battery", "mac");
        String code = call("POST", "/api/pair/start", mac, null).body().get("code").asString();
        String phone = call("POST", "/api/pair/claim", null, Map.of("code", code, "deviceName", "Pixel", "kind", "android"))
                .body().get("token").asString();

        JsonNode devices = call("GET", "/api/devices", mac, null).body();
        assertThat(devices.size()).isEqualTo(3); // the registering device, the Mac login and the phone
        String phoneId = null;
        for (JsonNode d : devices) if (d.get("kind").asString().equals("android")) phoneId = d.get("id").asString();

        assertThat(call("DELETE", "/api/devices/" + phoneId, mac, null).status()).isEqualTo(204);
        assertThat(call("GET", "/api/clips", phone, null).status()).isEqualTo(401);
        assertThat(call("GET", "/api/clips", mac, null).status()).isEqualTo(200);
    }

    @Test
    void websocketDeliversNewClipsToOtherDevicesOnly() throws Exception {
        String u = register(unique("ws"), "correct-horse-battery");
        String mac = login(u, "correct-horse-battery", "mac");
        String phone = login(u, "correct-horse-battery", "android");

        WsClient macWs = connectWs();
        macWs.socket.sendText(JSON.writeValueAsString(Map.of("type", "auth", "token", mac)), true);
        assertThat(macWs.next()).contains("ready");

        WsClient phoneWs = connectWs();
        phoneWs.socket.sendText(JSON.writeValueAsString(Map.of("type", "auth", "token", phone)), true);
        assertThat(phoneWs.next()).contains("ready");

        macWs.socket.sendText("{\"type\":\"ping\"}", true);
        assertThat(macWs.next()).contains("pong");

        UUID id = UUID.randomUUID();
        String payload = fakePayload();
        assertThat(postClip(phone, id, payload).status()).isEqualTo(201);

        JsonNode evt = JSON.readTree(macWs.next());
        assertThat(evt.get("type").asString()).isEqualTo("clip");
        assertThat(evt.get("clip").get("id").asString()).isEqualTo(id.toString());
        assertThat(evt.get("clip").get("payload").asString()).isEqualTo(payload);
        assertThat(phoneWs.messages.poll(500, TimeUnit.MILLISECONDS)).isNull(); // sender is not echoed

        macWs.socket.sendClose(1000, "bye");
        phoneWs.socket.sendClose(1000, "bye");
    }

    @Test
    void websocketRejectsBadToken() throws Exception {
        WsClient c = connectWs();
        c.socket.sendText("{\"type\":\"auth\",\"token\":\"nope\"}", true);
        long end = System.currentTimeMillis() + 5000;
        while (c.closeCode.get() == null && System.currentTimeMillis() < end) Thread.sleep(50);
        assertThat(c.closeCode.get()).isEqualTo(1008);
    }
}
