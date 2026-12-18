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
        /** Largest encrypted blob (an image up to 10 MiB plus encryption overhead). */
        @DefaultValue("10493952") long maxBlobBytes,
        /** Total encrypted blob bytes one group may hold at a time. */
        @DefaultValue("268435456") long groupBlobQuotaBytes,
        /** Total encrypted blob bytes one account may hold across all its groups. */
        @DefaultValue("536870912") long userBlobQuotaBytes) {
}
