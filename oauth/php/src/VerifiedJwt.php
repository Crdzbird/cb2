<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** What a JWT that passed every check says. */
final readonly class VerifiedJwt
{
    /**
     * @param array<string, mixed> $claims
     * @param list<string> $scope
     */
    public function __construct(
        public array $claims,
        public string $issuer,
        public string $subject,
        public string $clientId,
        public array $scope,
    ) {}
}
