package com.cipherbird.cb2.oauth;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.text.ParseException;
import java.util.List;
import java.util.Map;

/** JSON through the parser of the JWT library, and the few questions asked of what it gives. */
final class Json {
    private Json() {
    }

    /** The parser of Nimbus also takes a list of pairs for an object, which this refuses. */
    static Map<String, Object> parse(String text) throws ParseException {
        if (!text.stripLeading().startsWith("{")) {
            throw new ParseException("not a JSON object", 0);
        }
        return JSONObjectUtils.parse(text);
    }

    static Map<String, Object> claims(String text) {
        try {
            return parse(text);
        } catch (ParseException e) {
            throw new IllegalStateException("the engine gave claims that are no JSON", e);
        }
    }

    static String write(Map<String, ?> members) {
        return JSONObjectUtils.toJSONString(members);
    }

    static boolean isText(Object value) {
        return value instanceof String text && !text.isEmpty();
    }

    static boolean isTime(Object value) {
        return value instanceof Number number && Double.isFinite(number.doubleValue());
    }

    static List<?> list(Object value) {
        return value instanceof List<?> list ? list : List.of(value == null ? "" : value);
    }
}
