package com.clipsync.server;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** UzDevid ID sign-in against a fake provider: identity in, account out, secret never involved on the server. */
@ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SsoIntegrationTest extends ApiTestSupport {
    private static final String CLIENT = "test-client";
    private static volatile String subject = UUID.randomUUID().toString();
    private static volatile String audience = CLIENT;
    private static final HttpServer PROVIDER = start();

    private static HttpServer start() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            s.createContext("/token", ex -> {
                String claims = "{\"sub\":\"" + subject + "\",\"aud\":\"" + audience + "\",\"exp\":" + (System.currentTimeMillis() / 1000 + 600) + "}";
                String jwt = b64("{\"alg\":\"RS256\"}") + "." + b64(claims) + ".sig";
                byte[] out = ("{\"access_token\":\"" + jwt + "\",\"token_type\":\"Bearer\"}").getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, out.length);
                ex.getResponseBody().write(out);
                ex.close();
            });
            s.start();
            return s;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String b64(String s) { return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8)); }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("clipsync.sso-client-id", () -> CLIENT);
        r.add("clipsync.sso-client-secret", () -> "secret");
        r.add("clipsync.sso-token-endpoint", () -> "http://127.0.0.1:" + PROVIDER.getAddress().getPort() + "/token");
    }

    @AfterAll static void stop() { PROVIDER.stop(0); }

    @LocalServerPort int port;

    @Override protected int port() { return port; }

    private String ticket(boolean expectLinked) throws Exception {
        String state = call("GET", "/api/auth/sso/start", null, null).body().get("state").asString();
        Resp r = call("POST", "/api/auth/sso/exchange", null, Map.of("code", "abc", "state", state));
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().get("linked").asBoolean()).isEqualTo(expectLinked);
        return r.body().get("ticket").asString();
    }

    @Test
    void firstSignInCreatesTheAccountAndTheNextOneFindsIt() throws Exception {
        subject = UUID.randomUUID().toString();
        String start = call("GET", "/api/auth/sso/start", null, null).body().get("url").asString();
        assertThat(start).contains("client_id=test-client").contains("response_type=code").contains("state=");

        String ticket = ticket(false);
        Map<String, Object> body = new java.util.HashMap<>(registerBody("ignored", "correct-horse-battery"));
        body.remove("username");
        body.put("ticket", ticket);
        Resp reg = call("POST", "/api/auth/sso/register", null, body);
        assertThat(reg.status()).isEqualTo(201);
        assertThat(reg.body().get("token").asString()).isNotBlank();

        // the same identity again: it is recognised, and the username is the generated one
        String t2 = ticket(true);
        Resp again = call("POST", "/api/auth/sso/exchange", null,
                Map.of("code", "abc", "state", call("GET", "/api/auth/sso/start", null, null).body().get("state").asString()));
        String username = again.body().get("username").asString();
        assertThat(username).startsWith("uzd-");
        assertThat(t2).isNotBlank();

        // registering the same identity twice is refused
        Map<String, Object> second = new java.util.HashMap<>(body);
        assertThat(call("POST", "/api/auth/sso/register", null, second).status()).isEqualTo(409);
        // the normal login with the same secret works (the secret is the password; the server never saw it)
        assertThat(login(username, "correct-horse-battery", "web")).isNotBlank();
    }

    @Test
    void theSsoNameSpaceCannotBeSquatted() throws Exception {
        Map<String, Object> body = new java.util.HashMap<>(registerBody("uzd-abcdef123456", "correct-horse-battery"));
        assertThat(call("POST", "/api/auth/register", null, body).status()).isEqualTo(400);
    }

    @Test
    void forgedStateAndTicketAreRefused() throws Exception {
        assertThat(call("POST", "/api/auth/sso/exchange", null, Map.of("code", "abc", "state", "forged.state")).status()).isEqualTo(401);
        Map<String, Object> body = new java.util.HashMap<>(registerBody("x", "correct-horse-battery"));
        body.remove("username");
        body.put("ticket", "forged.ticket");
        assertThat(call("POST", "/api/auth/sso/register", null, body).status()).isEqualTo(401);
    }

    @Test
    void aTokenForAnotherClientIsRejected() throws Exception {
        audience = "someone-else";
        try {
            String state = call("GET", "/api/auth/sso/start", null, null).body().get("state").asString();
            assertThat(call("POST", "/api/auth/sso/exchange", null, Map.of("code", "abc", "state", state)).status()).isEqualTo(401);
        } finally {
            audience = CLIENT;
        }
    }
}
