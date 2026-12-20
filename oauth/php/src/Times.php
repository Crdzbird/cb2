<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** @internal */
final class Times
{
    /**
     * A time of an opened token in Unix seconds.
     *
     * @param array<string, mixed> $claims
     */
    public static function seconds(array $claims, string $name): int
    {
        $time = $claims[$name] ?? null;
        $at = is_string($time) ? strtotime($time) : false;
        return $at === false ? throw new OAuthException('invalid_token', 'claims_malformed') : $at;
    }
}
