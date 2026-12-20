<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** The status and the JSON of an answer; refusal is for your log. */
final readonly class Answer
{
    /** @param array<string, mixed> $body */
    public function __construct(public int $status, public array $body, public ?OAuthException $refusal = null) {}
}
