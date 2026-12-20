<?php

declare(strict_types=1);

namespace Cb2\OAuth;

use Psr\SimpleCache\CacheInterface;

/**
 * A key list behind an address: fetched when needed, and again for a key it
 * does not have. A cache keeps it between requests.
 *
 * @internal
 */
final readonly class RemoteKeys
{
    private const MAX_BYTES = 1_000_000;
    private const COOLDOWN = 30;
    private const FRESH = 600;
    private const TIMEOUT = 5.0;
    private const HERE = ['localhost', '127.0.0.1', '[::1]'];

    private string $name;

    /** @param \Closure(): int $clock */
    public function __construct(private string $address, private CacheInterface $cache, private \Closure $clock)
    {
        $url = parse_url($address);
        $scheme = $url['scheme'] ?? '';
        $host = $url['host'] ?? '';
        if ($host === '' || ($scheme !== 'https' && !($scheme === 'http' && in_array($host, self::HERE, true)))) {
            throw new \InvalidArgumentException("the keys of an issuer have to come over https: $address");
        }
        $this->name = 'cb2oauth.' . substr(hash('sha256', $address), 0, 40);
    }

    /**
     * The entry with this id, which is under the member kid. A made-up id makes
     * the list be fetched at most once every 30 seconds.
     *
     * @return array<mixed>|null
     */
    public function find(string $id): ?array
    {
        $now = ($this->clock)();
        $known = $this->cache->get($this->name);
        $entries = is_array($known) && is_array($known['keys'] ?? null) ? $known['keys'] : null;
        $at = is_array($known) && is_int($known['at'] ?? null) ? $known['at'] : 0;
        $found = self::entry($entries ?? [], $id);
        $age = $now - $at;
        if ($entries !== null && $age <= self::FRESH && ($found !== null || $age <= self::COOLDOWN)) {
            return $found;
        }
        $entries = $this->fetch();
        $this->cache->set($this->name, ['at' => $now, 'keys' => $entries], self::FRESH);
        return self::entry($entries, $id);
    }

    /**
     * @param array<mixed> $entries
     * @return array<mixed>|null
     */
    public static function entry(array $entries, string $id): ?array
    {
        foreach ($entries as $entry) {
            if (is_array($entry) && ($entry['kid'] ?? null) === $id) {
                return $entry;
            }
        }
        return null;
    }

    /** @return array<mixed> */
    private function fetch(): array
    {
        $options = ['follow_location' => 0, 'timeout' => self::TIMEOUT, 'header' => 'Accept: application/json'];
        $stream = @fopen($this->address, 'r', false, stream_context_create(['http' => $options]));
        if ($stream === false) {
            throw self::unavailable();
        }
        try {
            $headers = stream_get_meta_data($stream)['wrapper_data'] ?? [];
            $status = is_array($headers) && is_string($headers[0] ?? null) ? $headers[0] : '';
            $body = $this->read($stream);
        } finally {
            fclose($stream);
        }
        $document = preg_match('~^HTTP/\S+ 2\d\d~', $status) === 1 ? json_decode($body, true) : null;
        if (!is_array($document) || !is_array($document['keys'] ?? null)) {
            throw self::unavailable();
        }
        return $document['keys'];
    }

    /**
     * The timeout of a stream is for each read, so the whole is timed here.
     *
     * @param resource $stream
     */
    private function read($stream): string
    {
        $end = microtime(true) + self::TIMEOUT;
        $body = '';
        while (!feof($stream)) {
            $part = fread($stream, 65_536);
            $body .= $part;
            if ($part === false || strlen($body) > self::MAX_BYTES || microtime(true) > $end) {
                throw self::unavailable();
            }
        }
        return $body;
    }

    private static function unavailable(): OAuthException
    {
        return new OAuthException('temporarily_unavailable', 'keys');
    }
}
