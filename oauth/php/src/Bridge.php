<?php

declare(strict_types=1);

namespace Cb2\OAuth;

use Cb2\LocalKey;
use Cb2\Rules;
use Cb2\SecretKey;
use Psr\SimpleCache\CacheInterface;

/**
 * Everything of this package behind one object: JWTs become cb2 tokens, cb2
 * tokens become JWTs, and either can be changed on the way.
 */
final readonly class Bridge
{
    private const REGISTERED = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'cnf', 'client_id', 'scope', 'origin'];

    private AccessTokens $tokens;
    private Services $services;
    private ?Exchange $exchange;
    private ?HandOut $handOut;

    /** @var list<SecretKey> */
    private array $pairs;

    /**
     * @param string $issuer your own name in the tokens
     * @param array<int|string, string|Service> $services what tokens may be for:
     *        names, or a Service under its name
     * @param string|list<string> $key the kcb2.local or kcb2.secret text of your
     *        key, or a list of them of which the first makes tokens
     * @param string|null $keysAt for a service that only checks: the address of
     *        the issuer's publicKeys(), in place of a key
     * @param list<JwtIssuer> $trust the login providers whose JWTs you take; see Providers
     * @param array<int|string, string|Service> $partners the outside services
     *        that get a JWT, which $signing signs
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change sees
     *        every token before it is made, with the claims of the old one, and
     *        may alter it
     * @param CacheInterface|null $cache keeps keys between requests; required
     *        with $trust and $keysAt
     * @param (\Closure(): int)|null $clock gives Unix seconds, for tests
     */
    public function __construct(
        string $issuer,
        array $services,
        #[\SensitiveParameter] string|array $key = [],
        ?string $keysAt = null,
        array $trust = [],
        array $partners = [],
        private ?SigningKey $signing = null,
        private ?\Closure $change = null,
        ?CacheInterface $cache = null,
        ?\Closure $clock = null,
    ) {
        $texts = (array) $key;
        if (($texts === []) === ($keysAt === null)) {
            throw new \InvalidArgumentException('give either key or keysAt');
        }
        if (($partners === []) !== ($signing === null)) {
            throw new \InvalidArgumentException('partners and signing go together');
        }
        $read = fn(#[\SensitiveParameter] string $text): SecretKey => SecretKey::fromPaserk($text);
        $this->pairs = self::all($texts, 'kcb2.secret.') ? array_map($read, $texts) : [];
        $keys = $keysAt === null ? $this->keys($texts) : self::remote($keysAt, $cache, $clock);
        $this->tokens = new AccessTokens($issuer, $keys, clock: $clock);
        $this->services = new Services($services);
        $this->exchange = $trust === [] ? null : new Exchange(
            new JwtVerifier($trust, $cache, clock: $clock),
            $this->tokens,
            $services,
            change: $change,
        );
        $this->handOut = $signing === null ? null : new HandOut(
            $this->tokens,
            $this->services->names(),
            new Signing($issuer, $signing->key, $signing->id, $signing->algorithm),
            $partners,
            change: $change,
            clock: $clock,
        );
    }

    /**
     * A provider's JWT becomes a cb2 token.
     *
     * @param string|null $jwt the JWT, or a whole Authorization header with it
     * @param string $service the service the token is for
     * @param string|null $scope fewer scopes than the JWT has
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change alters this one token
     * @param string|null $nonce the one sent with the login an ID token is from
     * @param bool $proofChecked you checked the proof of a JWT tied to a client
     */
    public function fromJwt(
        #[\SensitiveParameter] ?string $jwt,
        string $service,
        ?string $scope = null,
        ?\Closure $change = null,
        ?string $nonce = null,
        bool $proofChecked = false,
        ?Kind $kind = null,
    ): string {
        $way = $this->exchange ?? throw new \LogicException('trust names no login provider');
        return $way->exchange(self::bare($jwt), $service, $scope, $proofChecked, $nonce, $kind, $change)->token;
    }

    /**
     * A cb2 token becomes a JWT.
     *
     * @param string|null $token the token, or a whole Authorization header with it
     * @param string $partner the partner the JWT is for
     * @param string|null $scope fewer scopes than the token has
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change alters this one JWT
     * @param Rules|null $rules the proof of a token tied to a client
     */
    public function toJwt(
        #[\SensitiveParameter] ?string $token,
        string $partner,
        ?string $scope = null,
        ?\Closure $change = null,
        ?Rules $rules = null,
    ): string {
        $way = $this->handOut ?? throw self::noPartners();
        return $way->exchange(self::bare($token), $partner, $scope, $rules, $change)->token;
    }

    /**
     * A cb2 token becomes another one, for the same or another service. It ends
     * when the old one does.
     *
     * @param string|null $token the token, or a whole Authorization header with it
     * @param string $service the service the new token is for
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change says what is different
     */
    public function change(
        #[\SensitiveParameter] ?string $token,
        string $service,
        ?\Closure $change = null,
        ?string $scope = null,
        ?Rules $rules = null,
    ): string {
        $limits = $this->services->get($service);
        $old = $this->tokens->verify(self::bare($token), $this->services->names(), rules: $rules);
        $text = fn(string $name): string => is_string($old[$name] ?? null) ? $old[$name] : '';
        $draft = new Draft(
            false,
            $service,
            $text('sub'),
            $text('client_id'),
            Scope::names(Scope::narrow(Scope::names($text('scope')), $scope, $limits->scopes)),
            $limits->lifetime,
            array_diff_key($old, array_flip(self::REGISTERED)),
        );
        $draft->changed($old, $this->change, $change);
        return $this->make($draft, array_intersect_key($old, ['origin' => 0]), Times::seconds($old, 'exp'), $text('cnf'));
    }

    /**
     * A new cb2 token for a user you signed in yourself.
     *
     * @param array<string, mixed> $claims of your own
     */
    public function issue(
        string $user,
        string $service,
        string $scope = '',
        string $clientId = 'own',
        ?int $lifetime = null,
        #[\SensitiveParameter] string $cnf = '',
        array $claims = [],
    ): string {
        $limits = $this->services->get($service);
        $names = Scope::names(Scope::narrow(Scope::names($scope), $scope, $limits->scopes));
        $draft = new Draft(false, $service, $user, $clientId, $names, $lifetime ?? $limits->lifetime, $claims);
        return $this->make($draft->changed([], $this->change), [], null, $cnf);
    }

    /**
     * The claims of a cb2 token for the service that asks.
     *
     * @param string|null $token the token, or a whole Authorization header with it
     * @param string $scope what the token has to allow
     * @param Rules|null $rules the proof of a token tied to a client
     * @return array<string, mixed>
     */
    public function open(#[\SensitiveParameter] ?string $token, string $service, string $scope = '', ?Rules $rules = null): array
    {
        return $this->tokens->verify(self::bare($token), $service, $scope, $rules);
    }

    /**
     * What to tell a service that asks whether a token is good (RFC 7662).
     *
     * @return array<string, mixed>
     */
    public function introspect(#[\SensitiveParameter] string $token, string $service): array
    {
        return (new Introspection($this->tokens))->answer(self::bare($token), $service);
    }

    /** Answers the body of a request to a token endpoint (RFC 8693) in both directions. */
    public function answer(#[\SensitiveParameter] string $body, ?string $nonce = null): Answer
    {
        return (new TokenEndpoint($this->exchange, $this->handOut))->answer($body, $nonce);
    }

    /**
     * The public half of your signing key as a JSON Web Key Set, for your partners.
     *
     * @return array{keys: list<array<string, string>>}
     */
    public function jwks(): array
    {
        $signing = $this->signing ?? throw self::noPartners();
        return ['keys' => [$signing->publicHalf()]];
    }

    /**
     * The document with your public cb2 keys, for services that check cb2.public tokens with keysAt.
     *
     * @return array{keys: list<array{kid: ?string, key: string}>}
     */
    public function publicKeys(): array
    {
        return $this->pairs === [] ? ['keys' => []] : Keys::list(...$this->pairs);
    }

    /** @param array<string, mixed> $kept */
    private function make(Draft $draft, array $kept, ?int $notAfter, #[\SensitiveParameter] string $cnf): string
    {
        return $this->tokens->issue(
            $draft->subject,
            $draft->clientId,
            $draft->audience,
            implode(' ', $draft->scope),
            $draft->lifetime,
            $notAfter,
            $cnf === '' ? null : $cnf,
            $draft->claims + $kept,
        )->token;
    }

    /** @param list<string> $texts */
    private function keys(#[\SensitiveParameter] array $texts): Keys
    {
        if ($this->pairs !== []) {
            return Keys::signing(...$this->pairs);
        }
        if (!self::all($texts, 'kcb2.local.')) {
            throw new \InvalidArgumentException('the keys are all kcb2.local or all kcb2.secret texts');
        }
        return Keys::shared(...array_map(fn(#[\SensitiveParameter] string $text) => LocalKey::fromPaserk($text), $texts));
    }

    /** @param (\Closure(): int)|null $clock */
    private static function remote(string $address, ?CacheInterface $cache, ?\Closure $clock): Keys
    {
        return Keys::at($address, $cache ?? throw new \InvalidArgumentException('keysAt needs a cache'), $clock);
    }

    /** @param list<string> $texts */
    private static function all(#[\SensitiveParameter] array $texts, string $start): bool
    {
        return array_filter($texts, fn(string $text): bool => !str_starts_with($text, $start)) === [];
    }

    private static function noPartners(): \LogicException
    {
        return new \LogicException('partners and signing are needed to hand out JWTs');
    }

    /** The token itself, of a token or of a whole Authorization header. */
    private static function bare(#[\SensitiveParameter] ?string $token): string
    {
        return preg_replace('/\ABearer +/i', '', $token ?? '') ?? '';
    }
}
