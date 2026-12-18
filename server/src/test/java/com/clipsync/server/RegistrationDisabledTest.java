package com.clipsync.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"clipsync.registration-enabled=false", "spring.datasource.url=jdbc:h2:mem:regoff;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1"})
class RegistrationDisabledTest extends ApiTestSupport {
    @LocalServerPort int port;

    @Override protected int port() { return port; }

    @Test
    void registrationCanBeClosed() throws Exception {
        Resp r = call("POST", "/api/auth/register", null, Map.of("username", "newuser", "password", "correct-horse-battery"));
        assertThat(r.status()).isEqualTo(403);
        assertThat(r.body().get("error").asString()).isEqualTo("registration_disabled");
    }
}
