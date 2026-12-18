package com.clipsync.server.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/** Rejects oversized request bodies before they are read into memory. */
public class BodyLimitFilter extends OncePerRequestFilter {
    private final long maxBytes;
    private final long maxBlobBytes;

    /** JSON bodies are capped at [maxBytes]; PUT /api/blobs/* streams to disk and has its own, larger cap. */
    public BodyLimitFilter(long maxBytes, long maxBlobBytes) { this.maxBytes = maxBytes; this.maxBlobBytes = maxBlobBytes; }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        boolean blob = req.getRequestURI().startsWith("/api/blobs/");
        if (req.getContentLengthLong() > (blob ? maxBlobBytes : maxBytes)) {
            res.setStatus(413);
            res.setContentType("application/json");
            res.getWriter().write("{\"error\":\"payload_too_large\",\"message\":\"request body is too large\"}");
            return;
        }
        chain.doFilter(req, res);
    }
}
