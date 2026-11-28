package com.cipherbird.cb2;

import java.lang.ref.PhantomReference;
import java.lang.ref.ReferenceQueue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Runs an action once its owner becomes unreachable, for the native
 * handles of keys that are never closed. This is the Android version of
 * the JVM library's class of the same name: Android has
 * {@code java.lang.ref.Cleaner} only from API 33, so a phantom reference
 * per owner and one daemon thread draining their queue do the same work
 * from API 26. An action that throws is dropped and the thread goes on.
 */
final class HandleCleaner {
    private static final ReferenceQueue<Object> QUEUE = new ReferenceQueue<>();
    private static final Set<Entry> PENDING = ConcurrentHashMap.newKeySet();

    static {
        Thread thread = new Thread(HandleCleaner::drain, "cb2-cleaner");
        thread.setDaemon(true);
        thread.start();
    }

    private HandleCleaner() {
    }

    static void register(Object owner, Runnable action) {
        PENDING.add(new Entry(owner, action));
    }

    private static void drain() {
        while (true) {
            try {
                Entry entry = (Entry) QUEUE.remove();
                PENDING.remove(entry);
                entry.action.run();
            } catch (InterruptedException | RuntimeException e) {
                continue;
            }
        }
    }

    private static final class Entry extends PhantomReference<Object> {
        final Runnable action;

        Entry(Object owner, Runnable action) {
            super(owner, QUEUE);
            this.action = action;
        }
    }
}
