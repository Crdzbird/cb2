<?php

/** The three ways of cb2-oauth, one after the other. Run it with: php examples/three_ways.php */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/LoginProvider.php';

use Cb2\LocalKey;
use Cb2\OAuth\{AccessTokens, Exchange, HandOut, Introspection, JwtIssuer, JwtVerifier, Keys, OAuthException, Signing, TokenEndpoint};

function say(string $kind, array $claims): string
{
    return "$kind from {$claims['iss']}: {$claims['sub']}, for {$claims['aud']}, may {$claims['scope']}\n";
}

function refusal(Closure $call): string
{
    try {
        $call();
        return "accepted\n";
    } catch (OAuthException $refused) {
        return "refused, $refused->reason\n";
    }
}

$provider = new LoginProvider();

echo "Way 1: the JWT of a login provider becomes a cb2 token of yours\n";
$tokens = new AccessTokens('https://me.example', Keys::shared(LocalKey::generate()));
$login = new JwtIssuer('https://login.example', audience: 'my-api', algorithms: ['ES256'], jwks: $provider->keys);
$exchange = new Exchange(new JwtVerifier([$login]), $tokens, ['orders', 'billing']);

$jwt = $provider->signIn('ana');
$ana = $exchange->exchange($jwt, 'orders', scope: 'read');
$opened = $tokens->verify($ana->token, 'orders', scope: 'read');
echo '  in:  ', say('JWT', readJwt($jwt));
echo '  out: ', say('cb2', $opened);
echo "  orders opens it:  welcome {$opened['sub']}\n";
echo '  billing opens it: ', refusal(fn() => $tokens->verify($ana->token, 'billing'));
$forged = (new LoginProvider())->signIn('ana');
echo '  a forged JWT:     ', refusal(fn() => $exchange->exchange($forged, 'orders'));

echo "\nWay 2: your own login server issues cb2\n";
$ben = $tokens->issue(subject: 'ben', clientId: 'web', audience: 'orders', scope: 'read');
echo '  out: ', say('cb2', $tokens->verify($ben->token, 'orders'));
$introspection = new Introspection($tokens);
$orders = $introspection->answer($ben->token, audience: 'orders');
$billing = $introspection->answer($ben->token, audience: 'billing');
echo '  orders asks about it:  ', $orders['active'] ? "active, {$orders['sub']} may {$orders['scope']}" : 'not active', "\n";
echo '  billing asks about it: ', $billing['active'] ? 'active' : 'not active', "\n";

echo "\nWay 3: a cb2 token becomes a JWT for an outside service\n";
$signing = new Signing('https://me.example', newKey(), keyId: 'me-1', algorithm: 'ES256');
$handOut = new HandOut($tokens, accepts: ['orders'], signing: $signing, audiences: ['https://partner.example']);
$out = $handOut->exchange($ana->token, 'https://partner.example');
echo '  in:  ', say('cb2', $opened);
echo '  out: ', say('JWT', readJwt($out->token));

echo "\nWay 1 as a request to a token endpoint\n";
$endpoint = new TokenEndpoint($exchange);
$form = fn(string $audience): string => http_build_query([
    'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
    'subject_token' => $jwt,
    'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
    'audience' => $audience,
]);
$good = $endpoint->answer($form('orders'));
$bad = $endpoint->answer($form('payroll'));
echo "  for orders:  $good->status, {$good->body['token_type']} ", substr($good->body['access_token'], 0, 9), "\n";
echo "  for payroll: $bad->status, {$bad->body['error']}\n";
