<?php

/** Tokens in both directions, and changed on the way. Run it with: php examples/bridge.php */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/LoginProvider.php';

use Cb2\LocalKey;
use Cb2\OAuth\{Bridge, Draft, JwtIssuer, OAuthException, SigningKey};

const PARTNER = 'https://partner.example';
$provider = new LoginProvider();

/**
 * A real provider is one line:
 * Providers::keycloak('https://login.example/realms/main', 'my-api')
 */
$login = new JwtIssuer('https://login.example', 'my-api', ['ES256'], jwks: $provider->keys, name: 'login');
$bridge = new Bridge(
    issuer: 'https://me.example',
    key: LocalKey::generate()->toPaserk(),
    trust: [$login],
    services: ['orders', 'billing'],
    partners: [PARTNER],
    signing: new SigningKey(newKey(), 'me-1', 'ES256'),
);

function say(string $kind, array $claims): void
{
    $role = isset($claims['role']) ? ", role {$claims['role']}" : '';
    echo "  $kind from {$claims['iss']}: {$claims['sub']}, for {$claims['aud']}, may {$claims['scope']}$role\n";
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

echo "The JWT of a login provider becomes a cb2 token of yours\n";
$jwt = $provider->signIn('ana');
$token = $bridge->fromJwt($jwt, 'orders', scope: 'read');
say('in:  JWT', readJwt($jwt));
say('out: cb2', $bridge->open($token, 'orders'));
echo '  billing opens it: ', refusal(fn() => $bridge->open($token, 'billing'));
$forged = (new LoginProvider())->signIn('ana');
echo '  a forged JWT:     ', refusal(fn() => $bridge->fromJwt($forged, 'orders'));

echo "\nThe same, changed on the way\n";
$changed = $bridge->fromJwt($jwt, 'orders', change: function (Draft $draft): void {
    $draft->subject = 'user-1';
    $draft->scope = ['read', 'print'];
    $draft->claims['role'] = 'admin';
});
say('out: cb2', $bridge->open($changed, 'orders'));

echo "\nA cb2 token becomes a JWT for a partner, changed on the way\n";
$out = $bridge->toJwt($changed, PARTNER, scope: 'read', change: function (Draft $draft, array $old): void {
    $draft->claims['role'] = $old['role'] === 'admin' ? 'buyer' : 'guest';
});
say('out: JWT', readJwt($out));

echo "\nA cb2 token becomes one for another service\n";
$audit = function (Draft $draft): void {
    $draft->claims['role'] = 'auditor';
};
say('out: cb2', $bridge->open($bridge->change($changed, 'billing', $audit, scope: 'read'), 'billing'));

echo "\nYour own login makes a cb2 token\n";
$ben = $bridge->issue('ben', 'orders', scope: 'read');
say('out: cb2', $bridge->open("Bearer $ben", 'orders'));
echo '  orders asks about it:  ', $bridge->introspect($ben, 'orders')['active'] ? 'active' : 'not active', "\n";
echo '  billing asks about it: ', $bridge->introspect($ben, 'billing')['active'] ? 'active' : 'not active', "\n";

echo "\nA request to your token endpoint\n";
$form = fn(string $audience): string => http_build_query([
    'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
    'subject_token' => $jwt,
    'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
    'audience' => $audience,
]);
$good = $bridge->answer($form('orders'));
$bad = $bridge->answer($form('payroll'));
echo "  for orders:  $good->status, {$good->body['token_type']} ", substr($good->body['access_token'], 0, 9), "\n";
echo "  for payroll: $bad->status, {$bad->body['error']}\n";
