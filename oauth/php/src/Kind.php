<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** The kind of a provider's token. */
enum Kind: string
{
    /** What a client calls a service with. */
    case AccessToken = 'access_token';

    /** What tells a client who signed in. */
    case IdToken = 'id_token';
}
