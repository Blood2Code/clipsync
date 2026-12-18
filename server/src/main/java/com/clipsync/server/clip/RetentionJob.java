package com.clipsync.server.clip;

import com.clipsync.server.blob.BlobRepository;
import com.clipsync.server.blob.BlobStore;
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
    private final BlobRepository blobs;
    private final BlobStore blobStore;

    public RetentionJob(ClipRepository clips, AppProperties props, RateLimiter limiter, BlobRepository blobs, BlobStore blobStore) {
        this.blobs = blobs;
        this.blobStore = blobStore;
        this.clips = clips;
        this.props = props;
        this.limiter = limiter;
    }

    @Scheduled(fixedDelayString = "PT5M", initialDelayString = "PT30S")
    public void purge() {
        int n = clips.purgeOlderThan(OffsetDateTime.now().minus(props.retention()));
        if (n > 0) log.info("purged {} expired clips", n);
        var expired = blobs.idsOlderThan(OffsetDateTime.now().minus(props.retention()));
        expired.forEach(blobStore::delete);
        if (!expired.isEmpty()) log.info("purged {} expired images", blobs.deleteAll(expired));
        blobStore.strays(blobs::exists, 3_600_000L).forEach(p -> { try { java.nio.file.Files.deleteIfExists(p); } catch (java.io.IOException ignored) { } });
        limiter.evictIdle();
    }
}
