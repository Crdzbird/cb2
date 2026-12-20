package com.cipherbird.cb2.oauth;

import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.PublicKey;
import com.cipherbird.cb2.Rules;
import com.cipherbird.cb2.SecretKey;
import com.cipherbird.cb2.Token;
import java.net.URI;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.stream.Stream;

/** The keys of access tokens. The caller keeps them open for as long as this is used. */
public final class AccessKeys {
    /** Opens a token under rules and an implicit assertion; gives the claims as JSON. */
    interface Opener {
        String open(String token, Rules rules, byte[] implicit);
    }

    /** Makes a token of claims as JSON. */
    interface Maker {
        String make(String claims, byte[] implicit);
    }

    private final Maker maker;
    private final Function<String, Opener> find;

    private AccessKeys(Maker maker, Function<String, Opener> find) {
        this.maker = maker;
        this.find = find;
    }

    /**
     * Shared keys, for cb2.local tokens.
     *
     * @param current the key that issues
     * @param others other keys still accepted
     * @return the keys
     */
    public static AccessKeys shared(LocalKey current, LocalKey... others) {
        Map<String, Opener> all = byId(Stream.concat(Stream.of(current), Stream.of(others)).toList(), LocalKey::keyId,
                key -> (token, rules, implicit) -> Token.open(key, token, rules, implicit));
        return new AccessKeys((claims, implicit) -> Token.seal(current, claims, implicit), all::get);
    }

    /**
     * Signing pairs, for cb2.public tokens.
     *
     * @param current the pair that issues
     * @param others other pairs still accepted
     * @return the keys
     */
    public static AccessKeys signing(SecretKey current, SecretKey... others) {
        Map<String, Opener> all = byId(Stream.concat(Stream.of(current), Stream.of(others)).toList(), SecretKey::keyId,
                key -> verifier(key.keyId(), key.publicKey()));
        return new AccessKeys((claims, implicit) -> Token.sign(current, claims, implicit), all::get);
    }

    /**
     * Public keys, for a service that only checks cb2.public tokens.
     *
     * @param keys the keys accepted
     * @return the keys
     */
    public static AccessKeys checking(PublicKey... keys) {
        return new AccessKeys(null, byId(List.of(keys), PublicKey::keyId,
                key -> (token, rules, implicit) -> Token.verify(key, token, rules, implicit))::get);
    }

    /**
     * The public keys behind the address of a list made by {@link #publish}.
     * The list is fetched when it is needed, and again for a key it does
     * not have.
     *
     * @param address an https address, or http on this computer
     * @return the keys
     */
    public static AccessKeys at(URI address) {
        return at(address, System::nanoTime);
    }

    static AccessKeys at(URI address, LongSupplier nanos) {
        return new AccessKeys(null, new RemoteKeys<>(address, AccessKeys::read, nanos)::find);
    }

    /**
     * The document with your public keys, for services that check cb2.public
     * tokens. Serve it as application/json.
     *
     * @param keys the pairs tokens are or will be signed with
     * @return the JSON text
     */
    public static String publish(SecretKey... keys) {
        return Json.write(Map.of("keys", Stream.of(keys).map(AccessKeys::entry).toList()));
    }

    private static Map<String, Object> entry(SecretKey key) {
        try (PublicKey half = key.publicKey()) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("kid", key.keyId());
            entry.put("key", half.toPaserk());
            return entry;
        }
    }

    private static Map<String, Opener> read(List<Map<String, Object>> entries) {
        Map<String, Opener> all = new HashMap<>();
        for (Map<String, Object> entry : entries) {
            String id = (String) entry.get("kid");
            all.put(id, verifier(id, PublicKey.fromPaserk((String) entry.get("key"))));
        }
        return all;
    }

    /** The key takes the id it is known under, since a token is checked against the id of its key. */
    private static Opener verifier(String id, PublicKey key) {
        key.setKeyId(id);
        return (token, rules, implicit) -> Token.verify(key, token, rules, implicit);
    }

    private static <K> Map<String, Opener> byId(List<K> keys, Function<K, String> id, Function<K, Opener> opener) {
        Map<String, Opener> all = new HashMap<>();
        for (K key : keys) {
            if (id.apply(key) == null || all.put(id.apply(key), opener.apply(key)) != null) {
                throw new IllegalArgumentException("every key needs an id of its own");
            }
        }
        return all;
    }

    Opener find(String id) {
        return find.apply(id);
    }

    String make(String claims, byte[] implicit) {
        if (maker == null) {
            throw new IllegalStateException("these keys can check tokens and not issue them");
        }
        return maker.make(claims, implicit);
    }
}
