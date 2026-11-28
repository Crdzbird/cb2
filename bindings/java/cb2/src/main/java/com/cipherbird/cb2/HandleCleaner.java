package com.cipherbird.cb2;

import java.lang.ref.Cleaner;

/**
 * Runs an action once its owner becomes unreachable, for the native
 * handles of keys that are never closed. On the JVM this is one shared
 * {@link Cleaner}; the Android library carries its own version of this
 * class, because Android has Cleaner only from API 33.
 */
final class HandleCleaner {
    private static final Cleaner CLEANER = Cleaner.create();

    private HandleCleaner() {
    }

    static void register(Object owner, Runnable action) {
        CLEANER.register(owner, action);
    }
}
