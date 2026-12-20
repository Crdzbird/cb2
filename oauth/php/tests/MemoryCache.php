<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

use Psr\SimpleCache\CacheInterface;

/** What is stored is written out and read back, as a real cache does it. */
final class MemoryCache implements CacheInterface
{
    /** @var array<string, string> */
    public array $entries = [];

    public function get(string $key, mixed $default = null): mixed
    {
        return isset($this->entries[$key]) ? unserialize($this->entries[$key], ['allowed_classes' => false]) : $default;
    }

    public function set(string $key, mixed $value, null|int|\DateInterval $ttl = null): bool
    {
        $this->entries[$key] = serialize($value);
        return true;
    }

    public function delete(string $key): bool
    {
        unset($this->entries[$key]);
        return true;
    }

    public function clear(): bool
    {
        $this->entries = [];
        return true;
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        foreach ($keys as $key) {
            yield $key => $this->get($key, $default);
        }
    }

    public function setMultiple(iterable $values, null|int|\DateInterval $ttl = null): bool
    {
        foreach ($values as $key => $value) {
            $this->set($key, $value);
        }
        return true;
    }

    public function deleteMultiple(iterable $keys): bool
    {
        foreach ($keys as $key) {
            $this->delete($key);
        }
        return true;
    }

    public function has(string $key): bool
    {
        return isset($this->entries[$key]);
    }
}
