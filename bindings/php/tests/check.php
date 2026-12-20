<?php

/** The few lines of a test framework these tests need. */
final class Check
{
    private static int $passed = 0;
    private static int $failed = 0;

    public static function test(string $name, Closure $body): void
    {
        try {
            $body();
            self::$passed++;
        } catch (Throwable $error) {
            self::$failed++;
            echo "FAILED $name: ", get_class($error), ' ', $error->getMessage(), ' at ', $error->getLine(), PHP_EOL;
        }
    }

    /** Equal in value and type; the order of keys does not count. */
    public static function same(mixed $expected, mixed $found, string $what = ''): void
    {
        if (self::sorted($expected) !== self::sorted($found)) {
            throw new LogicException("$what: expected " . json_encode($expected) . ', found ' . json_encode($found));
        }
    }

    private static function sorted(mixed $value): mixed
    {
        if (is_array($value)) {
            $value = array_map(self::sorted(...), $value);
            ksort($value);
        }
        return $value;
    }

    /** The name of the refusal, or "ok". */
    public static function verdict(Closure $body, mixed &$result = null): string
    {
        try {
            $result = $body();
            return 'ok';
        } catch (Cb2\Cb2Exception $error) {
            return $error->name;
        }
    }

    public static function end(): never
    {
        echo self::$passed, ' passed, ', self::$failed, ' failed', PHP_EOL;
        exit(self::$failed === 0 ? 0 : 1);
    }
}
