package com.clipsync.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"clipsync.admin-username=operator", "clipsync.admin-password=a-long-admin-password",
                "spring.datasource.url=jdbc:h2:mem:admin;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1"})
class AdminTest extends ApiTestSupport {
    @LocalServerPort int port;

    @Override protected int port() { return port; }

    private String adminToken() throws Exception {
        Resp r = call("POST", "/api/admin/login", null, Map.of("username", "operator", "password", "a-long-admin-password"));
        assertThat(r.status()).isEqualTo(200);
        return r.body().get("token").asString();
    }

    @Test
    void wrongCredentialsAndMissingTokenAreRefused() throws Exception {
        assertThat(call("POST", "/api/admin/login", null, Map.of("username", "operator", "password", "wrong-wrong-wrong")).status()).isEqualTo(401);
        assertThat(call("POST", "/api/admin/login", null, Map.of("username", "nobody", "password", "a-long-admin-password")).status()).isEqualTo(401);
        assertThat(call("GET", "/api/admin/stats", null, null).status()).isEqualTo(401);
        assertThat(call("GET", "/api/admin/stats", "not-a-token", null).status()).isEqualTo(401);
    }

    @Test
    void aDeviceTokenIsNotAnAdmin() throws Exception {
        register("plainuser1", "correct-horse-battery");
        String device = login("plainuser1", "correct-horse-battery", "other");
        assertThat(call("GET", "/api/admin/users", device, null).status()).isEqualTo(403);
    }

    @Test
    void adminSeesStatsAndUsersAndCanDeleteAnAccount() throws Exception {
        register("victim1", "correct-horse-battery");
        String device = login("victim1", "correct-horse-battery", "other");
        String admin = adminToken();

        assertThat(call("GET", "/api/admin/stats", admin, null).body().get("users").asLong()).isGreaterThanOrEqualTo(1);
        var users = call("GET", "/api/admin/users?q=VICTIM", admin, null).body();
        assertThat(users.size()).isEqualTo(1);
        assertThat(users.get(0).get("username").asString()).isEqualTo("victim1");
        assertThat(users.get(0).has("passwordHash")).isFalse();

        String id = users.get(0).get("id").asString();
        assertThat(call("DELETE", "/api/admin/users/" + id, admin, null).status()).isEqualTo(204);
        assertThat(call("GET", "/api/me", device, null).status()).isEqualTo(401); // its devices went with it
        assertThat(call("DELETE", "/api/admin/users/" + id, admin, null).status()).isEqualTo(404);

        assertThat(call("POST", "/api/admin/logout", admin, null).status()).isEqualTo(204);
        assertThat(call("GET", "/api/admin/stats", admin, null).status()).isEqualTo(401);
    }
}
