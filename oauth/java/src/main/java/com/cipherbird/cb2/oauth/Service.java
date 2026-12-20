package com.cipherbird.cb2.oauth;

import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * A service tokens may be made for.
 *
 * @param scopes the scopes its tokens may have, or null for all
 * @param lifetime the seconds they live, or null for the usual
 */
public record Service(Set<String> scopes, Long lifetime) {
    /** A service with no limits of its own. */
    public static final Service ANY = new Service(null, null);

    /**
     * Services with no limits of their own.
     *
     * @param names their names
     * @return a map for {@link Exchange} or {@link HandOut}
     */
    public static Map<String, Service> named(String... names) {
        return Stream.of(names).collect(Collectors.toMap(name -> name, name -> ANY));
    }

    static Map<String, Service> required(Map<String, Service> services) {
        if (services.isEmpty()) {
            throw new IllegalArgumentException("name the services tokens may be made for");
        }
        return Map.copyOf(services);
    }

    static Service in(Map<String, Service> services, String name) {
        Service service = name == null ? null : services.get(name);
        if (service == null) {
            throw new OAuthException("invalid_target", "audience", null);
        }
        return service;
    }
}
