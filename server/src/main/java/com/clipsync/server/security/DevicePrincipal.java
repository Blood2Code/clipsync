package com.clipsync.server.security;

import java.util.UUID;

public record DevicePrincipal(UUID userId, UUID deviceId, String kind, UUID groupId) {}
