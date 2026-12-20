package com.cipherbird.cb2.oauth;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;

/** Scopes: names separated by one space. */
final class Scopes {
    private Scopes() {
    }

    static List<String> names(Object text) {
        if (!(text instanceof String scope)) {
            return List.of();
        }
        return Arrays.stream(scope.split(" ")).filter(name -> !name.isEmpty()).distinct().toList();
    }

    /** What the old token has, cut to what the service allows; asked names have to be among them. */
    static List<String> narrow(Collection<String> has, String asked, Collection<String> allowed) {
        List<String> possible = has.stream().filter(name -> allowed == null || allowed.contains(name)).toList();
        if (asked == null) {
            return possible;
        }
        List<String> names = names(asked);
        if (!possible.containsAll(names)) {
            throw new OAuthException("invalid_scope", "scope", null);
        }
        return names;
    }
}
