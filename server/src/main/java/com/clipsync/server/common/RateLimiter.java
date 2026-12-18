package com.clipsync.server.common;

import com.clipsync.server.config.AppProperties;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/** Tiny in-memory sliding-window limiter for unauthenticated endpoints (login, register, pair claim). */
@Component
public class RateLimiter {
    private final int max;
    private final long windowNanos;
    private final ConcurrentHashMap<String, Deque<Long>> hits = new ConcurrentHashMap<>();

    public RateLimiter(AppProperties props) {
        this.max = props.authAttemptsPerWindow();
        this.windowNanos = props.authWindow().toNanos();
    }

    /** Records an attempt for the key; throws 429 if the key exceeded the window budget. */
    public void check(String key) {
        long now = System.nanoTime();
        Deque<Long> q = hits.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && now - q.peekFirst() > windowNanos) q.pollFirst();
            if (q.size() >= max) {
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "rate_limited",
                        "too many attempts, try again in " + Duration.ofNanos(windowNanos).toMinutes() + " minutes");
            }
            q.addLast(now);
        }
    }

    public void clear() { hits.clear(); }

    /** Drop idle keys so the map cannot grow forever. */
    public void evictIdle() {
        long now = System.nanoTime();
        hits.entrySet().removeIf(e -> {
            synchronized (e.getValue()) {
                return e.getValue().isEmpty() || now - e.getValue().peekLast() > windowNanos;
            }
        });
    }
}
