<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 80200
 * @undocumentable
 */

namespace Cb2 {

    /** Why something was refused. The message is "cb2: " and the name. */
    final class Cb2Exception extends \RuntimeException
    {
        /** The stable name, such as "expired", the same in every language. */
        public readonly string $name;
    }

    /**
     * A shared key: makes and opens cb2.local tokens, and wraps other keys.
     * @strict-properties
     * @not-serializable
     */
    final class LocalKey
    {
        private function __construct() {}

        public static function generate(): LocalKey {}

        public static function fromBytes(#[\SensitiveParameter] string $bytes): LocalKey {}

        public static function fromPaserk(#[\SensitiveParameter] string $text): LocalKey {}

        /** The kcb2.local. text. It is the key: keep it in a secret store. */
        public function toPaserk(): string {}

        /** The kcb2.lid. id, a digest that may be public. */
        public function paserkId(): string {}

        /** The id tokens name this key by, or null when it was cleared. */
        public function keyId(): ?string {}

        /** This key under another id, or under none. */
        public function withKeyId(?string $id): LocalKey {}
    }

    /**
     * The secret half of a signing pair: makes cb2.public tokens.
     * @strict-properties
     * @not-serializable
     */
    final class SecretKey
    {
        private function __construct() {}

        public static function generate(): SecretKey {}

        public static function fromBytes(#[\SensitiveParameter] string $bytes): SecretKey {}

        public static function fromPaserk(#[\SensitiveParameter] string $text): SecretKey {}

        /** The kcb2.secret. text. It is the key: keep it in a secret store. */
        public function toPaserk(): string {}

        public function publicKey(): PublicKey {}

        public function keyId(): ?string {}

        public function withKeyId(?string $id): SecretKey {}
    }

    /**
     * The public half of a signing pair: checks cb2.public tokens.
     * @strict-properties
     * @not-serializable
     */
    final class PublicKey
    {
        private function __construct() {}

        public static function fromBytes(string $bytes): PublicKey {}

        public static function fromPaserk(string $text): PublicKey {}

        public function toPaserk(): string {}

        /** The kcb2.pid. id. */
        public function paserkId(): string {}

        public function keyId(): ?string {}

        public function withKeyId(?string $id): PublicKey {}
    }

    /**
     * The secret half of a recipient pair: opens keys sealed to its public half.
     * @strict-properties
     * @not-serializable
     */
    final class RecipientKey
    {
        private function __construct() {}

        public static function generate(): RecipientKey {}

        public static function fromBytes(#[\SensitiveParameter] string $bytes): RecipientKey {}

        public static function fromPaserk(#[\SensitiveParameter] string $text): RecipientKey {}

        public function toPaserk(): string {}

        public function publicKey(): RecipientPublicKey {}

        public function paserkId(): string {}
    }

    /**
     * The public half of a recipient pair: seals keys to it.
     * @strict-properties
     * @not-serializable
     */
    final class RecipientPublicKey
    {
        private function __construct() {}

        public static function fromBytes(string $bytes): RecipientPublicKey {}

        public static function fromPaserk(string $text): RecipientPublicKey {}

        public function toPaserk(): string {}

        public function paserkId(): string {}
    }

    /**
     * Issuers and audiences both sides know, which compact tokens carry as numbers.
     * @strict-properties
     * @not-serializable
     */
    final class ClaimTable
    {
        /** @param array $entries a list of 1 to 256 different texts */
        public function __construct(array $entries) {}

        /** 32 bytes, to compare that both sides have the same table. */
        public function digest(): string {}
    }

    /**
     * What a service expects of a token. An issuer and an audience are
     * required, or the rules say that any will do.
     * @not-serializable
     */
    final class Rules
    {
        public readonly ?string $issuer;
        public readonly ?string $audience;
        public readonly ?string $subject;
        public readonly bool $allowAnyIssuer;
        public readonly bool $allowAnyAudience;
        public readonly bool $requireExp;
        public readonly ?int $now;
        public readonly int $clockSkew;
        public readonly ?int $maxLifetime;
        public readonly ?int $maxTokenBytes;
        public readonly ?\Closure $replay;
        public readonly ?array $seenJti;
        public readonly bool $requireCnf;
        public readonly bool $ignoreCnf;
        public readonly ?string $proof;
        public readonly ?Request $request;
        public readonly ?int $proofLifetime;
        public readonly ?\Closure $proofReplay;
        public readonly ?array $proofSeenJti;

        public function __construct(
            ?string $issuer = null,
            ?string $audience = null,
            ?string $subject = null,
            bool $allowAnyIssuer = false,
            bool $allowAnyAudience = false,
            bool $requireExp = true,
            ?int $now = null,
            int $clockSkew = 0,
            ?int $maxLifetime = null,
            ?int $maxTokenBytes = null,
            ?\Closure $replay = null,
            ?array $seenJti = null,
            bool $requireCnf = false,
            bool $ignoreCnf = false,
            ?string $proof = null,
            ?Request $request = null,
            ?int $proofLifetime = null,
            ?\Closure $proofReplay = null,
            ?array $proofSeenJti = null,
        ) {}
    }

    /** The request a holder proof is for. */
    final class Request
    {
        public readonly string $method;
        public readonly string $target;
        public readonly ?string $nonce;

        public function __construct(string $method, string $target, ?string $nonce = null) {}
    }

    /** Tokens that carry claims: cb2.local under a shared key, cb2.public under a signing pair. */
    final class Token
    {
        public static function seal(LocalKey $key, array $claims, string $implicit = ""): string {}

        public static function sign(SecretKey $key, array $claims, string $implicit = ""): string {}

        public static function open(LocalKey $key, string $token, Rules $rules, string $implicit = ""): array {}

        public static function verify(PublicKey $key, string $token, Rules $rules, string $implicit = ""): array {}

        /** The id of the key a token names. Nothing is checked yet: use it to pick a key. */
        public static function peekKeyId(string $token): ?string {}
    }

    /** The experimental cb3 forms: the same, in about half the length with a shared key. */
    final class Compact
    {
        public static function seal(LocalKey $key, array $claims, string $implicit = "", ?ClaimTable $table = null): string {}

        public static function sign(SecretKey $key, array $claims, string $implicit = "", ?ClaimTable $table = null): string {}

        public static function open(LocalKey $key, string $token, Rules $rules, string $implicit = "", ?ClaimTable $table = null): array {}

        public static function verify(PublicKey $key, string $token, Rules $rules, string $implicit = "", ?ClaimTable $table = null): array {}

        /** 16 bytes, or null when the token names no key. */
        public static function peekKeyDigest(string $token): ?string {}

        public static function keyDigest(string $id): string {}
    }

    /** The formats with any bytes as the message, and no claims. */
    final class RawToken
    {
        public static function seal(LocalKey $key, #[\SensitiveParameter] string $message, string $footer = "", string $implicit = ""): string {}

        public static function sign(SecretKey $key, string $message, string $footer = "", string $implicit = ""): string {}

        public static function open(LocalKey $key, string $token, string $footer = "", string $implicit = "", int $maxTokenBytes = 0): string {}

        public static function verify(PublicKey $key, string $token, string $footer = "", string $implicit = "", int $maxTokenBytes = 0): string {}
    }

    /** Proofs that a client holds the key its token is tied to. */
    final class Holder
    {
        /** With the proof key the issuer gave out, or with the key pair of the client. */
        public static function prove(LocalKey|SecretKey $key, Request $request, string $accessToken, string $id, ?int $now = null, int $lifetime = 60): string {}

        public static function normalizeTarget(string $uri): string {}
    }

    /** Keys encrypted under another key. */
    final class KeyWrap
    {
        public static function wrap(LocalKey $wrapping, LocalKey $key): string {}

        public static function unwrap(string $text, LocalKey $wrapping): LocalKey {}
    }

    /** Keys encrypted to a recipient. */
    final class KeySeal
    {
        public static function seal(RecipientPublicKey $to, LocalKey $key): string {}

        public static function unseal(string $text, RecipientKey $by): LocalKey {}
    }
}
