package com.clipsync.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/** Without ADMIN_USERNAME and ADMIN_PASSWORD there is no admin at all, whatever is sent. */
@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"clipsync.admin-username=operator", "clipsync.admin-password=short",
                "spring.datasource.url=jdbc:h2:mem:adminoff;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1"})
class AdminOffTest extends ApiTestSupport {
    @LocalServerPort int port;

    @Override protected int port() { return port; }

    @Test
    void aShortPasswordKeepsAdminOff() throws Exception {
        assertThat(call("POST", "/api/admin/login", null, Map.of("username", "operator", "password", "short")).status()).isEqualTo(404);
    }
}
