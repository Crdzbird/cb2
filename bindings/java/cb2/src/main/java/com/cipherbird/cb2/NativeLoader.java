package com.cipherbird.cb2;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;

/**
 * Finds and loads the native library, first match wins:
 * <ol>
 * <li>the file named by the system property {@value #LIBRARY_PROPERTY};</li>
 * <li>the library bundled in this jar for the running platform, under
 * {@code com/cipherbird/cb2/native/<os>-<arch>/}, extracted into a fresh
 * directory only the current user can read (under
 * {@value #TMPDIR_PROPERTY}, or java.io.tmpdir), loaded, then deleted;
 * skipped when {@value #BUNDLED_PROPERTY} is false;</li>
 * <li>{@code System.loadLibrary("cb2_jni")} from java.library.path.</li>
 * </ol>
 */
final class NativeLoader {
    static final String LIBRARY_PROPERTY = "cb2.jni.library";
    static final String BUNDLED_PROPERTY = "cb2.jni.bundled";
    static final String TMPDIR_PROPERTY = "cb2.jni.tmpdir";

    private static final String RESOURCE_ROOT = "/com/cipherbird/cb2/native/";
    private static final String NAME = "cb2_jni";
    private static final String DIRECTORY_PREFIX = "cb2-jni-";

    private static String source = "none";

    private NativeLoader() {
    }

    static String source() {
        return source;
    }

    @SuppressWarnings("restricted")
    static void load() {
        String path = System.getProperty(LIBRARY_PROPERTY);
        if (path != null && !path.isEmpty()) {
            System.load(path);
            source = "property";
            return;
        }
        UnsatisfiedLinkError bundledError = null;
        if (!"false".equalsIgnoreCase(System.getProperty(BUNDLED_PROPERTY))) {
            String platform = platform(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
            try {
                if (loadBundled(platform)) {
                    source = "bundled:" + platform;
                    return;
                }
            } catch (UnsatisfiedLinkError e) {
                bundledError = e;
            }
        }
        try {
            System.loadLibrary(NAME);
            source = "library-path";
        } catch (UnsatisfiedLinkError e) {
            if (bundledError != null) {
                e.addSuppressed(bundledError);
            }
            throw e;
        }
    }

    static String platform(String osName, String osArch) {
        String os = osName.toLowerCase(Locale.ROOT);
        String arch = osArch.toLowerCase(Locale.ROOT);
        String osPart;
        if (os.startsWith("mac") || os.startsWith("darwin")) {
            osPart = "macos";
        } else if (os.startsWith("windows")) {
            osPart = "windows";
        } else if (os.startsWith("linux")) {
            osPart = "linux";
        } else {
            osPart = os.replaceAll("[^a-z0-9]", "");
        }
        String archPart = switch (arch) {
            case "amd64", "x86_64", "x64" -> "x86_64";
            case "aarch64", "arm64" -> "aarch64";
            default -> arch.replaceAll("[^a-z0-9_]", "");
        };
        return osPart + "-" + archPart;
    }

    @SuppressWarnings("restricted")
    private static boolean loadBundled(String platform) {
        String name = System.mapLibraryName(NAME);
        try (InputStream in = NativeLoader.class.getResourceAsStream(RESOURCE_ROOT + platform + "/" + name)) {
            if (in == null) {
                return false;
            }
            Path root = tempRoot();
            deleteLeftovers(root);
            Path directory = Files.createTempDirectory(root, DIRECTORY_PREFIX);
            Path file = directory.resolve(name);
            try {
                Files.copy(in, file);
                System.load(file.toAbsolutePath().toString());
            } finally {
                delete(directory);
            }
            return true;
        } catch (IOException e) {
            UnsatisfiedLinkError error = new UnsatisfiedLinkError(
                    "cb2: cannot extract the bundled native library: " + e.getMessage());
            error.initCause(e);
            throw error;
        }
    }

    private static Path tempRoot() {
        String dir = System.getProperty(TMPDIR_PROPERTY);
        if (dir == null || dir.isEmpty()) {
            dir = System.getProperty("java.io.tmpdir");
        }
        return Paths.get(dir);
    }

    /**
     * Windows keeps a library that is in use, so there each run leaves its
     * copy behind and the next one deletes it. Copies that other programs
     * still use stay.
     */
    private static void deleteLeftovers(Path root) throws IOException {
        if (!System.getProperty("os.name", "").startsWith("Windows")) {
            return;
        }
        try (DirectoryStream<Path> old = Files.newDirectoryStream(root, DIRECTORY_PREFIX + "*")) {
            for (Path directory : old) {
                delete(directory);
            }
        }
    }

    private static boolean delete(Path directory) {
        try {
            Files.deleteIfExists(directory.resolve(System.mapLibraryName(NAME)));
            return Files.deleteIfExists(directory);
        } catch (IOException inUse) {
            return false;
        }
    }
}
