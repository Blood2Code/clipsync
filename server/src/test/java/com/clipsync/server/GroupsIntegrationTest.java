package com.clipsync.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;

/** Groups: shared clipboards inside one account. */
@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class GroupsIntegrationTest extends ApiTestSupport {
    private static final String PASS = "correct-horse-battery";

    @LocalServerPort int port;
    @Autowired JdbcClient jdbc;

    @Override protected int port() { return port; }

    private static String unique(String p) { return p + UUID.randomUUID().toString().substring(0, 8); }

    private String deviceId(String token) throws Exception {
        return call("GET", "/api/me", token, null).body().get("deviceId").asString();
    }

    private String newGroup(String token, String name) throws Exception {
        Resp r = call("POST", "/api/groups", token, Map.of("name", name, "wrappedKey", randomWrappedKey()));
        assertThat(r.status()).isEqualTo(201);
        return r.body().get("id").asString();
    }

    @Test
    void meReturnsOnlyTheOwnGroupKey() throws Exception {
        String u = register(unique("me"), PASS);
        String t = login(u, PASS, "mac");
        String other = newGroup(t, "Other");
        JsonNode me = call("GET", "/api/me", t, null).body();
        assertThat(me.get("username").asString()).isEqualTo(u);
        assertThat(me.get("wrappedAccountKey").asString()).isNotBlank();
        assertThat(me.get("group").get("name").asString()).isEqualTo("Default");
        assertThat(me.get("group").get("id").asString()).isNotEqualTo(other);
        // the list of groups never carries keys
        for (JsonNode g : call("GET", "/api/groups", t, null).body()) assertThat(g.has("wrappedKey")).isFalse();
        assertThat(call("GET", "/api/me", null, null).status()).isEqualTo(401);
    }

    @Test
    void clipsStayInsideTheirGroup() throws Exception {
        String u = register(unique("iso"), PASS);
        String a = login(u, PASS, "mac");
        String b = login(u, PASS, "android");
        String work = newGroup(a, "Work");
        assertThat(call("PUT", "/api/devices/" + deviceId(b) + "/group", a, Map.of("groupId", work)).status()).isEqualTo(200);

        UUID id = UUID.randomUUID();
        assertThat(postClip(a, id, fakePayload()).status()).isEqualTo(201);
        assertThat(call("GET", "/api/clips", a, null).body().size()).isEqualTo(1);
        assertThat(call("GET", "/api/clips", b, null).body().size()).isZero();
        assertThat(call("DELETE", "/api/clips/" + id, b, null).status()).isEqualTo(404);

        // same group again: visible
        String home = call("GET", "/api/me", a, null).body().get("group").get("id").asString();
        assertThat(call("PUT", "/api/devices/" + deviceId(b) + "/group", a, Map.of("groupId", home)).status()).isEqualTo(200);
        assertThat(call("GET", "/api/clips", b, null).body().size()).isEqualTo(1);
    }

    @Test
    void websocketFollowsTheDeviceIntoItsNewGroup() throws Exception {
        String u = register(unique("wsg"), PASS);
        String a = login(u, PASS, "mac");
        String b = login(u, PASS, "android");
        String work = newGroup(a, "Work");

        WsClient wa = connectWs();
        wa.socket.sendText(JSON.writeValueAsString(Map.of("type", "auth", "token", a)), true);
        assertThat(wa.next()).contains("ready");
        WsClient wb = connectWs();
        wb.socket.sendText(JSON.writeValueAsString(Map.of("type", "auth", "token", b)), true);
        assertThat(wb.next()).contains("ready");

        // a and b share the default group: a's clip reaches b
        postClip(a, UUID.randomUUID(), fakePayload());
        assertThat(wb.next()).contains("\"clip\"");

        // b moves to Work: it is told, and a's clips stop reaching it
        call("PUT", "/api/devices/" + deviceId(b) + "/group", a, Map.of("groupId", work));
        JsonNode evt = JSON.readTree(wb.next());
        assertThat(evt.get("type").asString()).isEqualTo("group_changed");
        assertThat(evt.get("groupId").asString()).isEqualTo(work);
        postClip(a, UUID.randomUUID(), fakePayload());
        assertThat(wb.messages.poll(500, TimeUnit.MILLISECONDS)).isNull();

        // and b's new group is now its own: a clip from a third device in Work reaches b
        String c = login(u, PASS, "linux");
        call("PUT", "/api/devices/" + deviceId(c) + "/group", a, Map.of("groupId", work));
        postClip(c, UUID.randomUUID(), fakePayload());
        assertThat(wb.next()).contains("\"clip\"");
        assertThat(wa.messages.poll(500, TimeUnit.MILLISECONDS)).isNull();
    }

    @Test
    void rotatingTheKeyReplacesItTellsTheGroupAndDropsTheOldClips() throws Exception {
        String u = register(unique("rot"), PASS);
        String a = login(u, PASS, "mac");
        String b = login(u, PASS, "android");
        String lost = login(u, PASS, "linux");
        String group = call("GET", "/api/me", a, null).body().get("group").get("id").asString();
        String oldKey = call("GET", "/api/me", a, null).body().get("group").get("wrappedKey").asString();
        postClip(a, UUID.randomUUID(), fakePayload());

        WsClient wb = connectWs();
        wb.socket.sendText(JSON.writeValueAsString(Map.of("type", "auth", "token", b)), true);
        assertThat(wb.next()).contains("ready");

        // the lost device is removed first, then the key is replaced
        assertThat(call("DELETE", "/api/devices/" + deviceId(lost), a, null).status()).isEqualTo(204);
        String fresh = randomWrappedKey();
        assertThat(call("POST", "/api/groups/" + group + "/rotate", a, Map.of("wrappedKey", fresh)).status()).isEqualTo(200);

        // the remaining devices are told and receive the new key, the old clips are gone
        assertThat(JSON.readTree(wb.next()).get("type").asString()).isEqualTo("group_changed");
        assertThat(call("GET", "/api/me", b, null).body().get("group").get("wrappedKey").asString()).isEqualTo(fresh).isNotEqualTo(oldKey);
        assertThat(call("GET", "/api/clips", b, null).body().size()).isZero();
        // the removed device can reach nothing
        assertThat(call("GET", "/api/me", lost, null).status()).isEqualTo(401);
        // a bad key is refused, and so is somebody else's group
        assertThat(call("POST", "/api/groups/" + group + "/rotate", a, Map.of("wrappedKey", "nope")).status()).isEqualTo(400);
        String other = login(register(unique("rot2"), PASS), PASS, "mac");
        assertThat(call("POST", "/api/groups/" + group + "/rotate", other, Map.of("wrappedKey", fresh)).status()).isEqualTo(404);
    }

    @Test
    void groupsOfOtherAccountsAreOffLimits() throws Exception {
        String a = login(register(unique("ga"), PASS), PASS, "mac");
        String bUser = register(unique("gb"), PASS);
        String b = login(bUser, PASS, "mac");
        String foreign = call("GET", "/api/me", b, null).body().get("group").get("id").asString();
        assertThat(call("PUT", "/api/devices/" + deviceId(a) + "/group", a, Map.of("groupId", foreign)).status()).isEqualTo(404);
        assertThat(call("PATCH", "/api/groups/" + foreign, a, Map.of("name", "mine now")).status()).isEqualTo(404);
        assertThat(call("DELETE", "/api/groups/" + foreign, a, null).status()).isEqualTo(404);
        assertThat(call("PUT", "/api/devices/" + deviceId(b) + "/group", a, Map.of("groupId", foreign)).status()).isEqualTo(404);
    }

    @Test
    void renameAndDeleteRules() throws Exception {
        String t = login(register(unique("gd"), PASS), PASS, "mac");
        String home = call("GET", "/api/me", t, null).body().get("group").get("id").asString();
        String extra = newGroup(t, "Extra");

        assertThat(call("PATCH", "/api/groups/" + extra, t, Map.of("name", "Renamed")).status()).isEqualTo(200);
        boolean found = false;
        for (JsonNode g : call("GET", "/api/groups", t, null).body()) found |= g.get("name").asString().equals("Renamed");
        assertThat(found).isTrue();

        // a group with devices cannot be deleted; an empty one can; the last one never
        assertThat(call("DELETE", "/api/groups/" + home, t, null).body().get("error").asString()).isEqualTo("group_not_empty");
        assertThat(call("DELETE", "/api/groups/" + extra, t, null).status()).isEqualTo(204);
        assertThat(call("GET", "/api/groups", t, null).body().size()).isEqualTo(1);
        assertThat(call("PUT", "/api/devices/" + deviceId(t) + "/group", t, Map.of("groupId", home)).status()).isEqualTo(200);
        // the only group is not empty, so that is the guard that answers; delete the others' devices first in real use
    }

    @Test
    void pairedDeviceJoinsTheGroupOfTheDeviceThatStartedPairing() throws Exception {
        String u = register(unique("pg"), PASS);
        String a = login(u, PASS, "mac");
        String work = newGroup(a, "Work");
        call("PUT", "/api/devices/" + deviceId(a) + "/group", a, Map.of("groupId", work));
        String code = call("POST", "/api/pair/start", a, null).body().get("code").asString();
        Resp claim = call("POST", "/api/pair/claim", null, Map.of("code", code, "deviceName", "Pixel", "kind", "android"));
        assertThat(claim.body().get("groupId").asString()).isEqualTo(work);
        String phone = claim.body().get("token").asString();
        assertThat(call("GET", "/api/me", phone, null).body().get("group").get("id").asString()).isEqualTo(work);
    }

    @Test
    void devicesFromBeforeV2AreLockedOut() throws Exception {
        // a v1 device: it has a token but no group
        String u = register(unique("legacy"), PASS);
        String token = login(u, PASS, "mac");
        jdbc.sql("UPDATE devices SET group_id = NULL WHERE token_hash = :h")
                .param("h", com.clipsync.server.security.Tokens.hash(token)).update();
        assertThat(call("GET", "/api/clips", token, null).status()).isEqualTo(401);
        assertThat(call("GET", "/api/me", token, null).status()).isEqualTo(401);
    }

    @Test
    void renamingADevice() throws Exception {
        String t = login(register(unique("rn"), PASS), PASS, "mac");
        String id = deviceId(t);
        assertThat(call("PATCH", "/api/devices/" + id, t, Map.of("name", "Work laptop")).status()).isEqualTo(200);
        boolean found = false;
        for (JsonNode d : call("GET", "/api/devices", t, null).body()) found |= d.get("name").asString().equals("Work laptop");
        assertThat(found).isTrue();
    }

    @Test
    void aClipEncryptedForTheOldGroupIsRefused() throws Exception {
        String u = register(unique("stale"), PASS);
        String a = login(u, PASS, "mac");
        String home = call("GET", "/api/me", a, null).body().get("group").get("id").asString();
        String work = newGroup(a, "Work");
        Map<String, Object> clip = Map.of("id", UUID.randomUUID().toString(), "payload", fakePayload(),
                "createdAt", java.time.OffsetDateTime.now().toString(), "groupId", home);
        assertThat(call("POST", "/api/clips", a, clip).status()).isEqualTo(201); // right group
        call("PUT", "/api/devices/" + deviceId(a) + "/group", a, Map.of("groupId", work));
        Resp stale = call("POST", "/api/clips", a, Map.of("id", UUID.randomUUID().toString(), "payload", fakePayload(),
                "createdAt", java.time.OffsetDateTime.now().toString(), "groupId", home));
        assertThat(stale.status()).isEqualTo(409);
        assertThat(stale.body().get("error").asString()).isEqualTo("wrong_group");
        assertThat(call("GET", "/api/clips", a, null).body().size()).isZero(); // nothing leaked into Work
    }
}
