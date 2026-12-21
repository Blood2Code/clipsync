package com.clipsync.server.sso;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** One single page serves every address the browser can land on: /auth-callback (back from UzDevid ID) and /profile. */
@Controller
public class CallbackPage {
    @GetMapping({"/auth-callback", "/profile"})
    public String callback() { return "forward:/index.html"; }
}
