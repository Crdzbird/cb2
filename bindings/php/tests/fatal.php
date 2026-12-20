<?php

/** A fatal error inside a check ends the script, and nothing else: run.sh looks at the exit code. */

use Cb2\{LocalKey, Rules, Token};

ini_set('memory_limit', '8M');
$key = LocalKey::generate();
$token = Token::seal($key, ['iss' => 'i', 'aud' => 'a', 'jti' => '1', 'exp' => '2099-01-01T00:00:00Z']);
Token::open($key, $token, new Rules('i', 'a', replay: fn() => str_repeat('x', 1 << 30) !== ''));
echo 'not reached', PHP_EOL;
