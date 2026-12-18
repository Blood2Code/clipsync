package com.clipsync.server.clip;

import com.clipsync.server.common.RateLimiter;
import com.clipsync.server.config.AppProperties;
import java.time.OffsetDateTime;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class RetentionJob {
    private static final Logger log = LoggerFactory.getLogger(RetentionJob.class);

    private final ClipRepository clips;
    private final AppProperties props;
    private final RateLimiter limiter;

    public RetentionJob(ClipRepository clips, AppProperties props, RateLimiter limiter) {
        this.clips = clips;
        this.props = props;
        this.limiter = limiter;
    }

    @Scheduled(fixedDelayString = "PT5M", initialDelayString = "PT30S")
    public void purge() {
        int n = clips.purgeOlderThan(OffsetDateTime.now().minus(props.retention()));
        if (n > 0) log.info("purged {} expired clips", n);
        limiter.evictIdle();
    }
}
