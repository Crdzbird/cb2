<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** A new token, its lifetime in seconds and its scope, empty when it has none. */
final readonly class Issued
{
    public function __construct(
        #[\SensitiveParameter] public string $token,
        public int $expiresIn,
        public string $scope,
    ) {}
}
