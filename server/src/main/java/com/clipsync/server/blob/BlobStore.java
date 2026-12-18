package com.clipsync.server.blob;

import com.clipsync.server.config.AppProperties;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.UUID;
import java.util.stream.Stream;
import org.springframework.stereotype.Component;

/** Files named by blob id. Only UUIDs ever reach the file system, so paths cannot be steered. */
@Component
public class BlobStore {
    private final Path dir;

    public BlobStore(AppProperties props) {
        this.dir = Path.of(props.blobDir()).toAbsolutePath();
        try {
            Files.createDirectories(dir);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public Path path(UUID id) { return dir.resolve(id + ".blob"); }

    /** Streams [in] to a temp file; fails with [TooLarge] as soon as more than [max] bytes arrive. */
    public Path receive(UUID id, InputStream in, long max) throws IOException {
        Path tmp = dir.resolve(id + "." + UUID.randomUUID() + ".part");
        try (var out = Files.newOutputStream(tmp)) {
            byte[] buf = new byte[64 * 1024];
            long total = 0;
            for (int n; (n = in.read(buf)) > 0; ) {
                total += n;
                if (total > max) throw new TooLarge();
                out.write(buf, 0, n);
            }
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
        return tmp;
    }

    public void commit(Path tmp, UUID id) throws IOException {
        Files.move(tmp, path(id), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    public void discard(Path tmp) {
        try { Files.deleteIfExists(tmp); } catch (IOException ignored) { }
    }

    public void delete(UUID id) {
        try { Files.deleteIfExists(path(id)); } catch (IOException ignored) { }
    }

    /** Blob files whose id is not in [known] and that are older than [graceMillis] (leftovers of deleted groups, crashed uploads). */
    public java.util.List<Path> strays(java.util.function.Predicate<UUID> known, long graceMillis) {
        try (Stream<Path> files = Files.list(dir)) {
            long cutoff = System.currentTimeMillis() - graceMillis;
            return files.filter(p -> {
                String name = p.getFileName().toString();
                try {
                    if (Files.getLastModifiedTime(p).toMillis() > cutoff) return false;
                    if (name.endsWith(".part")) return true;
                    if (!name.endsWith(".blob")) return false;
                    return !known.test(UUID.fromString(name.substring(0, name.length() - 5)));
                } catch (IOException | IllegalArgumentException e) {
                    return false;
                }
            }).toList();
        } catch (IOException e) {
            return java.util.List.of();
        }
    }

    public static class TooLarge extends IOException {}
}
