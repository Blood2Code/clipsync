package com.clipsync.server.common;

import java.util.Base64;
import org.springframework.http.HttpStatus;

/** Shape checks for the opaque key material clients send. The server can verify the size, never the content. */
public final class KeyFormat {
    private KeyFormat() {}

    /** AES-256-GCM of a 32-byte key: nonce (12) + key (32) + tag (16). */
    public static final int WRAPPED_KEY_BYTES = 12 + 32 + 16;

    /** A wrapped key as standard base64 (same encoding as clip payloads). */
    public static void wrappedKey(String value, String field) {
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw bad(field, "must be standard base64");
        }
        if (raw.length != WRAPPED_KEY_BYTES) throw bad(field, "must be a wrapped 256-bit key (" + WRAPPED_KEY_BYTES + " bytes)");
    }

    /** {@code bytes} random bytes as unpadded base64url (salt, derived auth key). */
    public static void base64Url(String value, int bytes, String field) {
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw bad(field, "must be unpadded base64url");
        }
        if (raw.length != bytes) throw bad(field, "must be " + bytes + " bytes");
    }

    private static ApiException bad(String field, String why) {
        return new ApiException(HttpStatus.BAD_REQUEST, "invalid_request", field + ": " + why);
    }
}
