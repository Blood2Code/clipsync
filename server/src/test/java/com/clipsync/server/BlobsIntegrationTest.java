package com.clipsync.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/** Encrypted binary blobs: raw bytes in, the same bytes out, only inside the group. */
@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class BlobsIntegrationTest extends ApiTestSupport {
    private static final String PASS = "correct-horse-battery";

    @LocalServerPort int port;

    @Override protected int port() { return port; }

    private static String unique(String p) { return p + UUID.randomUUID().toString().substring(0, 8); }

    private static byte[] bytes(int n) {
        byte[] b = new byte[n];
        new java.util.Random(n).nextBytes(b);
        return b;
    }

    private HttpResponse<byte[]> put(String token, UUID id, byte[] body) throws Exception {
        var req = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/blobs/" + id))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/octet-stream")
                .PUT(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        return http.send(req, HttpResponse.BodyHandlers.ofByteArray());
    }

    private HttpResponse<byte[]> get(String token, UUID id) throws Exception {
        var b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/blobs/" + id)).GET();
        if (token != null) b.header("Authorization", "Bearer " + token);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    @Test
    void bytesRoundTripExactlyAndAreIdempotent() throws Exception {
        String u = register(unique("blob"), PASS);
        String a = login(u, PASS, "mac");
        String b = login(u, PASS, "android");
        UUID id = UUID.randomUUID();
        byte[] data = bytes(150_000);
        assertThat(put(a, id, data).statusCode()).isEqualTo(201);
        assertThat(put(a, id, data).statusCode()).isEqualTo(200); // retry after a lost response
        var got = get(b, id);
        assertThat(got.statusCode()).isEqualTo(200);
        assertThat(got.body()).isEqualTo(data);
        assertThat(got.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
    }

    @Test
    void anotherGroupAndAnonymousCannotReadIt() throws Exception {
        String u = register(unique("iso"), PASS);
        String a = login(u, PASS, "mac");
        UUID id = UUID.randomUUID();
        assertThat(put(a, id, bytes(1000)).statusCode()).isEqualTo(201);
        String other = login(register(unique("stranger"), PASS), PASS, "mac");
        // another account's device cannot fetch, replace or delete it, and cannot tell it exists
        assertThat(get(other, id).statusCode()).isEqualTo(404);
        assertThat(put(other, id, bytes(900)).statusCode()).isEqualTo(404);
        assertThat(call("DELETE", "/api/blobs/" + id, other, null).status()).isEqualTo(404);
        assertThat(get(null, id).statusCode()).isEqualTo(401);
        // a second group of the same account is also separate
        String g = call("POST", "/api/groups", a, Map.of("name", "Work", "wrappedKey", randomWrappedKey())).body().get("id").asString();
        String b = login(u, PASS, "android");
        String devB = call("GET", "/api/me", b, null).body().get("deviceId").asString();
        call("PUT", "/api/devices/" + devB + "/group", a, Map.of("groupId", g));
        assertThat(get(b, id).statusCode()).isEqualTo(404);
    }

    @Test
    void limitsAreEnforcedWhileStreaming() throws Exception {
        String t = login(register(unique("lim"), PASS), PASS, "mac");
        assertThat(put(t, UUID.randomUUID(), bytes(200_001)).statusCode()).isEqualTo(413);
        assertThat(put(t, UUID.randomUUID(), bytes(10)).statusCode()).isEqualTo(400); // too short to be an encrypted blob
        // quota 300000 per group: 150000 + 150000 fit, the next does not; deleting frees room
        UUID first = UUID.randomUUID();
        assertThat(put(t, first, bytes(150_000)).statusCode()).isEqualTo(201);
        assertThat(put(t, UUID.randomUUID(), bytes(150_000)).statusCode()).isEqualTo(201);
        var full = put(t, UUID.randomUUID(), bytes(5000));
        assertThat(full.statusCode()).isEqualTo(413);
        assertThat(new String(full.body())).contains("quota_exceeded");
        assertThat(call("DELETE", "/api/blobs/" + first, t, null).status()).isEqualTo(204);
        assertThat(put(t, UUID.randomUUID(), bytes(5000)).statusCode()).isEqualTo(201);
        assertThat(get(t, first).statusCode()).isEqualTo(404);
    }

    @Test
    void parallelUploadsCannotJumpOverTheQuota() throws Exception {
        String t = login(register(unique("par"), PASS), PASS, "mac");
        var pool = java.util.concurrent.Executors.newFixedThreadPool(4);
        try {
            var futures = new java.util.ArrayList<java.util.concurrent.Future<Integer>>();
            for (int i = 0; i < 4; i++) {
                UUID id = UUID.randomUUID();
                futures.add(pool.submit(() -> put(t, id, bytes(150_000)).statusCode()));
            }
            int created = 0;
            for (var f : futures) if (f.get() == 201) created++;
            assertThat(created).isEqualTo(2); // the quota holds exactly two of them, however the requests interleave
        } finally {
            pool.shutdown();
        }
    }

    @Test
    void deletingAGroupRemovesItsFilesToo() throws Exception {
        String u = register(unique("gdel"), PASS);
        String a = login(u, PASS, "mac");
        String work = call("POST", "/api/groups", a, Map.of("name", "Work", "wrappedKey", randomWrappedKey())).body().get("id").asString();
        String devA = call("GET", "/api/me", a, null).body().get("deviceId").asString();
        String home = call("GET", "/api/me", a, null).body().get("group").get("id").asString();
        call("PUT", "/api/devices/" + devA + "/group", a, Map.of("groupId", work));
        UUID id = UUID.randomUUID();
        assertThat(put(a, id, bytes(2000)).statusCode()).isEqualTo(201);
        var file = java.nio.file.Path.of("target/test-blobs", id + ".blob");
        assertThat(file).exists();
        call("PUT", "/api/devices/" + devA + "/group", a, Map.of("groupId", home));
        assertThat(call("DELETE", "/api/groups/" + work, a, null).status()).isEqualTo(204);
        assertThat(file).doesNotExist();
    }
}
