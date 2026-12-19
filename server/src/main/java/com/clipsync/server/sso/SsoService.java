package com.clipsync.server.sso;

import com.clipsync.server.common.ApiException;
import com.clipsync.server.config.AppProperties;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

/**
 * UzDevid ID sign-in (OAuth 2.0 authorization code). It only tells this server <em>who</em> the person is: the stable
 * subject of the identity. It never carries an encryption key; the account's keys still come from a secret chosen by the
 * person and processed on their device.
 *
 * <p>State and tickets are stateless: {@code payload.expiry.mac}, signed with a key that exists only in this process.
 * The access token is read without a signature check because it arrives straight from the provider's token endpoint over
 * TLS, in answer to a request that carried the client secret; its audience and expiry are still checked.
 */
@Service
public class SsoService {
    private static final Duration STATE_TTL = Duration.ofMinutes(10);
    private static final Duration TICKET_TTL = Duration.ofMinutes(10);
    private static final String SCOPES = "openid id:profile";

    private final AppProperties props;
    private final ObjectMapper json = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private final byte[] macKey = new byte[32];

    public SsoService(AppProperties props) {
        this.props = props;
        new SecureRandom().nextBytes(macKey);
    }

    public boolean enabled() { return props.ssoEnabled(); }

    private void requireEnabled() {
        if (!enabled()) throw new ApiException(HttpStatus.NOT_FOUND, "sso_disabled", "single sign-on is not set up on this server");
    }

    /** The page to send the browser to, and the state the page must keep and hand back. */
    public record Start(String url, String state) {}

    public Start start() {
        requireEnabled();
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        String state = sign("s", Base64.getUrlEncoder().withoutPadding().encodeToString(nonce), STATE_TTL);
        String base = props.ssoAuthorizationEndpoint();
        String url = base + (base.contains("?") ? "&" : "?") + "response_type=code"
                + "&client_id=" + enc(props.ssoClientId())
                + "&redirect_uri=" + enc(props.ssoRedirectUri())
                + "&scope=" + enc(SCOPES)
                + "&state=" + enc(state);
        return new Start(url, state);
    }

    /** Swaps the one-time code for the person's identity. @return a ticket for the next step */
    public String exchange(String code, String state) {
        requireEnabled();
        verify("s", state);
        String form = "grant_type=authorization_code&code=" + enc(code)
                + "&redirect_uri=" + enc(props.ssoRedirectUri())
                + "&client_id=" + enc(props.ssoClientId())
                + "&client_secret=" + enc(props.ssoClientSecret());
        HttpResponse<String> res;
        try {
            res = http.send(HttpRequest.newBuilder(URI.create(props.ssoTokenEndpoint()))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
        } catch (Exception e) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "sso_unreachable", "could not reach UzDevid ID");
        }
        if (res.statusCode() != 200) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "sso_rejected", "UzDevid ID did not accept the sign-in (try again)");
        }
        try {
            String access = json.readTree(res.body()).path("access_token").asText("");
            String[] parts = access.split("\\.");
            if (parts.length != 3) throw new IllegalArgumentException("not a JWT");
            JsonNode claims = json.readTree(Base64.getUrlDecoder().decode(parts[1]));
            JsonNode aud = claims.path("aud");
            boolean audOk = aud.isArray() ? streamContains(aud, props.ssoClientId()) : props.ssoClientId().equals(aud.asText());
            if (!audOk || claims.path("exp").asLong(0) < Instant.now().getEpochSecond()) throw new IllegalArgumentException("bad claims");
            String sub = UUID.fromString(claims.path("sub").asText()).toString();
            return sign("t", sub, TICKET_TTL);
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "sso_rejected", "UzDevid ID sent a token this server cannot accept");
        }
    }

    /** @return the SSO subject the ticket was issued for */
    public String subjectOf(String ticket) {
        requireEnabled();
        return verify("t", ticket);
    }

    private static boolean streamContains(JsonNode array, String value) {
        for (JsonNode n : array) if (value.equals(n.asText())) return true;
        return false;
    }

    private static String enc(String v) { return URLEncoder.encode(v, StandardCharsets.UTF_8).replace("+", "%20"); }

    private String sign(String kind, String payload, Duration ttl) {
        String body = kind + "|" + payload + "|" + Instant.now().plus(ttl).getEpochSecond();
        return Base64.getUrlEncoder().withoutPadding().encodeToString(body.getBytes(StandardCharsets.UTF_8)) + "." + mac(body);
    }

    private String verify(String kind, String token) {
        try {
            String[] p = token.split("\\.");
            String body = new String(Base64.getUrlDecoder().decode(p[0]), StandardCharsets.UTF_8);
            if (!MessageDigest.isEqual(mac(body).getBytes(StandardCharsets.UTF_8), p[1].getBytes(StandardCharsets.UTF_8))) throw new IllegalArgumentException();
            String[] f = body.split("\\|");
            if (!f[0].equals(kind) || Long.parseLong(f[2]) < Instant.now().getEpochSecond()) throw new IllegalArgumentException();
            return f[1];
        } catch (Exception e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "sso_expired", "the sign-in expired; start again");
        }
    }

    private String mac(String body) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(macKey, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(m.doFinal(body.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
