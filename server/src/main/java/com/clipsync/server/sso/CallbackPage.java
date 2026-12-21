package com.clipsync.server.sso;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** One single page serves every address the browser can land on: /auth-callback (back from UzDevid ID), /profile and /download. */
@Controller
public class CallbackPage {
    @GetMapping({"/auth-callback", "/profile", "/download", "/developers"})
    public String callback() { return "forward:/index.html"; }
}
