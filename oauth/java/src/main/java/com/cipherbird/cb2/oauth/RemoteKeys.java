package com.cipherbird.cb2.oauth;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.LongSupplier;

/** A key list behind an address: fetched when needed, and again for a key it does not have, at most every 30 seconds. */
final class RemoteKeys<K> {
    private static final int MAX_BYTES = 1_000_000;
    private static final int OK = 200;
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final long COOLDOWN = Duration.ofSeconds(30).toNanos();
    private static final long FRESH = Duration.ofMinutes(10).toNanos();
    private static final Set<String> LOCAL = Set.of("localhost", "127.0.0.1", "[::1]");
    private static final HttpClient CLIENT =
            HttpClient.newBuilder().connectTimeout(TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build();

    private final URI address;
    private final Function<List<Map<String, Object>>, Map<String, K>> read;
    private final LongSupplier nanos;
    private Map<String, K> known = Map.of();
    private Long fetched;

    RemoteKeys(URI address, Function<List<Map<String, Object>>, Map<String, K>> read, LongSupplier nanos) {
        boolean local = "http".equals(address.getScheme()) && LOCAL.contains(String.valueOf(address.getHost()));
        if (!"https".equals(address.getScheme()) && !local) {
            throw new IllegalArgumentException("the keys of an issuer have to come over https: " + address);
        }
        this.address = address;
        this.read = read;
        this.nanos = nanos;
    }

    synchronized K find(String id) {
        long age = fetched == null ? Long.MAX_VALUE : nanos.getAsLong() - fetched;
        if (age > FRESH || (!known.containsKey(id) && age > COOLDOWN)) {
            refresh();
        }
        return known.get(id);
    }

    private void refresh() {
        try {
            known = read.apply(entries(Json.parse(fetch())));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new OAuthException("temporarily_unavailable", "keys", e);
        } catch (IOException | ParseException | RuntimeException e) {
            throw new OAuthException("temporarily_unavailable", "keys", e);
        }
        fetched = nanos.getAsLong();
    }

    private String fetch() throws IOException, InterruptedException {
        HttpRequest request =
                HttpRequest.newBuilder(address).timeout(TIMEOUT).header("Accept", "application/json").build();
        var answer = CLIENT.send(request, BodyHandlers.ofInputStream());
        try (InputStream body = answer.body()) {
            if (answer.statusCode() != OK) {
                throw new IOException("the key list answered " + answer.statusCode());
            }
            byte[] bytes = body.readNBytes(MAX_BYTES + 1);
            if (bytes.length > MAX_BYTES) {
                throw new IOException("the key list is too long");
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    /** The members of "keys" of a JSON Web Key Set or a list of cb2 keys. */
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> entries(Map<String, Object> document) {
        return ((List<?>) document.get("keys")).stream().map(entry -> (Map<String, Object>) entry).toList();
    }
}
