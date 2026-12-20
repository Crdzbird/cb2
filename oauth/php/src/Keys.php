<?php

declare(strict_types=1);

namespace Cb2\OAuth;

use Cb2\Cb2Exception;
use Cb2\LocalKey;
use Cb2\PublicKey;
use Cb2\SecretKey;
use Psr\SimpleCache\CacheInterface;

/** The keys of access tokens. */
final class Keys
{
    /**
     * @param array<string, LocalKey|PublicKey> $byId
     */
    private function __construct(
        private readonly array $byId,
        private readonly LocalKey|SecretKey|null $current = null,
        private readonly ?RemoteKeys $remote = null,
    ) {}

    /** For cb2.local tokens. The first key issues, all of them are accepted. */
    public static function shared(LocalKey $current, LocalKey ...$others): self
    {
        return new self(self::byId([$current, ...$others]), $current);
    }

    /** For cb2.public tokens. The first key issues, all of them are accepted. */
    public static function signing(SecretKey $current, SecretKey ...$others): self
    {
        return new self(self::byId(array_map(self::publicHalf(...), [$current, ...$others])), $current);
    }

    /** For a service that only checks cb2.public tokens. */
    public static function checking(PublicKey $key, PublicKey ...$others): self
    {
        return new self(self::byId([$key, ...$others]));
    }

    /**
     * The public keys behind the address of a list(). It is fetched when
     * needed, and again for a key it does not have. The address is https, or
     * http on this computer. The cache keeps the list between requests; what is
     * in it is trusted.
     *
     * @param \Closure(): int $clock gives Unix seconds, for tests
     */
    public static function at(string $address, CacheInterface $cache, ?\Closure $clock = null): self
    {
        return new self([], null, new RemoteKeys($address, $cache, $clock ?? time(...)));
    }

    /**
     * The document with your public keys, for services that check cb2.public
     * tokens. Serve it as JSON, and name its address in at().
     *
     * @return array{keys: list<array{kid: ?string, key: string}>}
     */
    public static function list(SecretKey $current, SecretKey ...$others): array
    {
        $entry = fn(PublicKey $key): array => ['kid' => $key->keyId(), 'key' => $key->toPaserk()];
        return ['keys' => array_map($entry, array_map(self::publicHalf(...), array_values([$current, ...$others])))];
    }

    /** @internal */
    public function find(string $id): LocalKey|PublicKey|null
    {
        if ($this->remote === null) {
            return $this->byId[$id] ?? null;
        }
        $text = $this->remote->find($id)['key'] ?? null;
        try {
            return is_string($text) ? PublicKey::fromPaserk($text)->withKeyId($id) : null;
        } catch (Cb2Exception $cause) {
            throw new OAuthException('temporarily_unavailable', 'keys', $cause);
        }
    }

    /** @internal */
    public function current(): LocalKey|SecretKey
    {
        return $this->current ?? throw new \LogicException('these keys can check tokens and not issue them');
    }

    /** The public half under the id of its secret key, since a token is checked against the id of its key. */
    private static function publicHalf(SecretKey $key): PublicKey
    {
        return $key->publicKey()->withKeyId($key->keyId());
    }

    /**
     * @param array<LocalKey|PublicKey> $keys
     * @return array<string, LocalKey|PublicKey>
     */
    private static function byId(array $keys): array
    {
        $found = [];
        foreach ($keys as $key) {
            $id = $key->keyId();
            if ($id === null || isset($found[$id])) {
                throw new \InvalidArgumentException('every key needs an id of its own');
            }
            $found[$id] = $key;
        }
        return $found;
    }
}
