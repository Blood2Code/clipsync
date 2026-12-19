package com.clipsync.server.sso;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** UzDevid ID sends the browser back to /auth-callback: serve the same single page, which finishes the sign-in. */
@Controller
public class CallbackPage {
    @GetMapping("/auth-callback")
    public String callback() { return "forward:/index.html"; }
}
