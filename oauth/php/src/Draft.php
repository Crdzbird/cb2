<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/**
 * A token before it is made, for a change to alter in place. What it cannot
 * alter is who makes the token, for whom it is, and that it ends with the old
 * one.
 */
final class Draft
{
    private const OWN = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'cnf', 'client_id', 'scope'];

    /**
     * @internal
     *
     * @param bool $isJwt whether it becomes a JWT, and not a cb2 token
     * @param string $audience the service or partner it is for
     * @param string $subject the user
     * @param string $clientId the client the token is given to
     * @param list<string> $scope what it allows
     * @param int|null $lifetime in seconds, null for the usual
     * @param array<string, mixed> $claims claims of your own
     */
    public function __construct(
        public readonly bool $isJwt,
        public readonly string $audience,
        public string $subject,
        public string $clientId,
        public array $scope = [],
        public ?int $lifetime = null,
        public array $claims = [],
    ) {}

    /**
     * Runs every change there is.
     *
     * @internal
     * @param array<string, mixed> $old
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null ...$changes
     */
    public function changed(array $old, ?\Closure ...$changes): self
    {
        foreach (array_filter($changes) as $change) {
            $change($this, $old);
        }
        if ($this->subject === '') {
            throw new \InvalidArgumentException('a token needs a subject');
        }
        $taken = array_intersect(self::OWN, array_keys($this->claims));
        if ($taken !== []) {
            throw new \InvalidArgumentException(reset($taken) . ' is not a claim of your own');
        }
        $this->scope = Scope::names(implode(' ', $this->scope));
        return $this;
    }
}
