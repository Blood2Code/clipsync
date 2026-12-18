package com.clipsync.server.security;

import com.clipsync.server.auth.DeviceRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/** Authenticates "Authorization: Bearer <device token>" against the stored token hashes. */
public class TokenAuthFilter extends OncePerRequestFilter {
    private final DeviceRepository devices;

    public TokenAuthFilter(DeviceRepository devices) { this.devices = devices; }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String header = req.getHeader("Authorization");
        if (header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String token = header.substring(7).trim();
            devices.findByTokenHash(Tokens.hash(token)).ifPresent(p -> {
                var auth = new UsernamePasswordAuthenticationToken(p, null, List.of());
                SecurityContextHolder.getContext().setAuthentication(auth);
                devices.touch(p.deviceId());
            });
        }
        chain.doFilter(req, res);
    }
}
