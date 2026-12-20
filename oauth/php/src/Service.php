<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** What tokens for a service may have: the scopes, all when null, and a lifetime in seconds. */
final readonly class Service
{
    /** @param list<string>|null $scopes */
    public function __construct(public ?array $scopes = null, public ?int $lifetime = null) {}
}
