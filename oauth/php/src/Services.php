<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/**
 * The services tokens may be made for.
 *
 * @internal
 */
final readonly class Services
{
    /** @var array<string, Service> */
    private array $byName;

    /** @param array<int|string, string|Service> $given names, or services under their names */
    public function __construct(array $given)
    {
        $byName = [];
        foreach ($given as $name => $service) {
            $byName[is_string($service) ? $service : (string) $name] = is_string($service) ? new Service() : $service;
        }
        if ($byName === []) {
            throw new \InvalidArgumentException('name the services tokens may be made for');
        }
        $this->byName = $byName;
    }

    /** @return list<string> */
    public function names(): array
    {
        return array_map(strval(...), array_keys($this->byName));
    }

    public function get(string $name): Service
    {
        return $this->byName[$name] ?? throw new OAuthException('invalid_target', 'audience');
    }
}
