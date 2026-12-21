package com.clipsync.server.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties(prefix = "clipsync")
public record AppProperties(
        @DefaultValue("true") boolean registrationEnabled,
        @DefaultValue("1048576") int maxPayloadBytes,
        @DefaultValue("50") int historyLimit,
        @DefaultValue("24h") Duration retention,
        @DefaultValue("5m") Duration pairCodeTtl,
        @DefaultValue("10") int authAttemptsPerWindow,
        @DefaultValue("15m") Duration authWindow,
        /** Makes the salt returned for unknown usernames stable, so it does not reveal which users exist. Random per process if unset. */
        @DefaultValue("") String saltPepper,
        /** Where encrypted blobs are stored. */
        @DefaultValue("blobs") String blobDir,
        /** Largest encrypted blob (a file up to 25 MiB plus encryption overhead). */
        @DefaultValue("26226688") long maxBlobBytes,
        /** Total encrypted blob bytes one group may hold at a time. */
        @DefaultValue("268435456") long groupBlobQuotaBytes,
        /** Total encrypted blob bytes one account may hold across all its groups. */
        @DefaultValue("536870912") long userBlobQuotaBytes,
        /** The operator's own login for /admin: a username and a password (12+ characters), nothing else. Admin is off unless both are set. */
        @DefaultValue("") String adminUsername,
        @DefaultValue("") String adminPassword,
        /** UzDevid ID single sign-on. Off unless the client id and secret are set. */
        @DefaultValue("") String ssoClientId,
        @DefaultValue("") String ssoClientSecret,
        @DefaultValue("https://clipboard.joinlab.uz/auth-callback") String ssoRedirectUri,
        @DefaultValue("https://auth.uzdevid.com/") String ssoAuthorizationEndpoint,
        @DefaultValue("https://api.uzdevid.com/id/auth/oauth/token") String ssoTokenEndpoint) {
    public boolean adminEnabled() { return !adminUsername.isBlank() && adminPassword.length() >= 12; }
    public boolean ssoEnabled() { return !ssoClientId.isBlank() && !ssoClientSecret.isBlank(); }
}
