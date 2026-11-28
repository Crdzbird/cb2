package com.cipherbird.cb2.android;

import static org.junit.Assume.assumeNoException;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;
import org.opentest4j.TestAbortedException;

/**
 * Runs on the device every test method of the JVM binding's own suites,
 * bindings/java/cb2/src/test/java and bindings/java/cb2-kotlin/src/test/kotlin,
 * which this module compiles into its instrumented test APK. Those suites
 * are written for JUnit 5; the Android test runner speaks JUnit 4, so this
 * class finds their @Test methods by reflection and runs each one, after
 * the class's @BeforeEach methods, on a fresh instance. A JUnit 5
 * assumption that fails marks the case skipped, as on the JVM.
 */
@RunWith(Parameterized.class)
public final class BindingSuiteTest {
    private static final String[] SUITES = {
        "com.cipherbird.cb2.ClaimTableTest",
        "com.cipherbird.cb2.CompactTest",
        "com.cipherbird.cb2.HolderLocalTest",
        "com.cipherbird.cb2.KeyLifecycleTest",
        "com.cipherbird.cb2.LocalTest",
        "com.cipherbird.cb2.NativeLoaderTest",
        "com.cipherbird.cb2.PublicTest",
        "com.cipherbird.cb2.RulesTest",
        "com.cipherbird.cb2.SealTest",
        "com.cipherbird.cb2.kotlin.ClaimTableKtTest",
        "com.cipherbird.cb2.kotlin.ClaimsJsonTest",
        "com.cipherbird.cb2.kotlin.CompactKtTest",
        "com.cipherbird.cb2.kotlin.HolderLocalKtTest",
        "com.cipherbird.cb2.kotlin.LocalKtTest",
        "com.cipherbird.cb2.kotlin.PublicKtTest",
        "com.cipherbird.cb2.kotlin.SealKtTest",
    };

    private final Method method;

    public BindingSuiteTest(String name, Method method) {
        this.method = method;
    }

    @Parameters(name = "{0}")
    public static List<Object[]> cases() throws ClassNotFoundException {
        System.setProperty("cb2.test.source", "library-path");
        List<Object[]> cases = new ArrayList<>();
        for (String suite : SUITES) {
            Class<?> type = Class.forName(suite);
            Method[] methods = type.getDeclaredMethods();
            Arrays.sort(methods, Comparator.comparing(Method::getName));
            for (Method m : methods) {
                if (m.isAnnotationPresent(org.junit.jupiter.api.Test.class)) {
                    cases.add(new Object[] {type.getSimpleName() + "." + m.getName(), m});
                }
            }
        }
        return cases;
    }

    @org.junit.Test
    public void run() throws Throwable {
        Class<?> type = method.getDeclaringClass();
        Constructor<?> constructor = type.getDeclaredConstructor();
        constructor.setAccessible(true);
        Object instance = constructor.newInstance();
        try {
            for (Method m : type.getDeclaredMethods()) {
                if (m.isAnnotationPresent(org.junit.jupiter.api.BeforeEach.class)) {
                    m.setAccessible(true);
                    m.invoke(instance);
                }
            }
            method.setAccessible(true);
            method.invoke(instance);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof TestAbortedException) {
                assumeNoException(e.getCause());
            }
            throw e.getCause();
        }
    }
}
