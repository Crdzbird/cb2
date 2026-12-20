<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/**
 * Scopes: names separated by one space.
 *
 * @internal
 */
final class Scope
{
    /**
     * The names in a scope text, each once.
     *
     * @return list<string>
     */
    public static function names(string $text): array
    {
        return array_values(array_unique(array_filter(explode(' ', $text), fn(string $name): bool => $name !== '')));
    }

    /**
     * What the old token has, cut to what the service allows; asked names have
     * to be among them.
     *
     * @param list<string> $has
     * @param list<string>|null $allowed
     */
    public static function narrow(array $has, ?string $asked, ?array $allowed): string
    {
        $possible = $allowed === null ? $has : array_intersect($has, $allowed);
        $names = $asked === null ? $possible : self::names($asked);
        if (array_diff($names, $possible) !== []) {
            throw new OAuthException('invalid_scope', 'scope');
        }
        return implode(' ', $names);
    }
}
