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
        @DefaultValue("") String saltPepper) {
}
