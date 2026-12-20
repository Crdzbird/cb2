<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/**
 * A refusal.
 *
 * error is what to answer: invalid_token, invalid_scope, invalid_target,
 * invalid_request, insufficient_scope or temporarily_unavailable. reason says
 * which check failed, for the log and not for the client.
 */
final class OAuthException extends \RuntimeException
{
    public function __construct(
        public readonly string $error,
        public readonly string $reason,
        ?\Throwable $previous = null,
    ) {
        parent::__construct("$error: $reason", 0, $previous);
    }

    /** The HTTP status that goes with the error when a service refuses a request. */
    public function status(): int
    {
        return ['invalid_token' => 401, 'insufficient_scope' => 403, 'temporarily_unavailable' => 503][$this->error] ?? 400;
    }
}
