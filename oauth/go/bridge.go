package cb2oauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
)

// Settings are those of a Bridge.
type Settings struct {
	// Issuer is your own name in the tokens.
	Issuer string
	// Keys are the kcb2.local or kcb2.secret texts of your keys, all of one
	// kind. The first makes tokens, all are accepted.
	Keys []string
	// KeysAt is the address of the issuer's PublicKeys, in place of Keys, for
	// a service that only checks.
	KeysAt string
	// Trust are the login providers whose JWTs you take.
	Trust []JWTIssuer
	// Services are what tokens may be for; see Services.
	Services map[string]Service
	// Partners are the outside services that get a JWT.
	Partners map[string]Service
	// Signing signs those JWTs. Its Issuer may be left empty, and its Key may
	// be a PEM text.
	Signing Signing
	// Change sees every token before it is made.
	Change Change
}

// Bridge is everything of this package behind one object: JWTs become cb2
// tokens, cb2 tokens become JWTs, and either can be changed on the way.
type Bridge struct {
	tokens   *AccessTokens
	exchange *Exchange
	handOut  *HandOut
	services map[string]Service
	change   Change
	signing  Signing
	pairs    []*cb2.SecretKey
}

// Options are those of one call. The zero value is fine for most.
type Options struct {
	// Scope asks for fewer scopes than the old token has, or with Open names
	// what the token has to allow.
	Scope string
	// Change alters this one token.
	Change Change
	// Rules have the proof of a cb2 token tied to a client.
	Rules cb2.Rules
	// Checks is what you know about a JWT, such as the nonce of a login.
	Checks JWTChecks
}

func only(options []Options) Options {
	if len(options) == 0 {
		return Options{}
	}
	return options[0]
}

// bare gives the token itself, of a token or of a whole Authorization header.
func bare(token string) string {
	const bearer = "bearer "
	if len(token) > len(bearer) && strings.EqualFold(token[:len(bearer)], bearer) {
		return strings.TrimLeft(token[len(bearer):], " ")
	}
	return token
}

// NewBridge makes a bridge.
func NewBridge(settings Settings) (*Bridge, error) {
	bridge := &Bridge{services: maps.Clone(settings.Services), change: settings.Change, signing: settings.Signing}
	if len(settings.Services) == 0 {
		return nil, errNoServices
	}
	keys, err := bridge.readKeys(settings)
	if err != nil {
		return nil, err
	}
	if bridge.tokens, err = NewAccessTokens(settings.Issuer, keys); err != nil {
		return nil, err
	}
	if len(settings.Trust) > 0 {
		jwts, err := NewJWTVerifier(settings.Trust...)
		if err != nil {
			return nil, err
		}
		bridge.exchange = &Exchange{jwts: jwts, tokens: bridge.tokens, services: bridge.services, Change: settings.Change}
	}
	if (len(settings.Partners) == 0) != (settings.Signing.Key == nil) {
		return nil, errors.New("cb2oauth: Partners and Signing go together")
	}
	if len(settings.Partners) == 0 {
		return bridge, nil
	}
	bridge.signing.Issuer = settings.Issuer
	if bridge.signing.Key, err = privateKey(settings.Signing.Key); err != nil {
		return nil, err
	}
	accepts := slices.Collect(maps.Keys(bridge.services))
	bridge.handOut, err = NewHandOut(bridge.tokens, accepts, bridge.signing, settings.Partners)
	if err == nil {
		bridge.handOut.Change = settings.Change
	}
	return bridge, err
}

func (b *Bridge) readKeys(settings Settings) (*Keys, error) {
	if (len(settings.Keys) == 0) == (settings.KeysAt == "") {
		return nil, errors.New("cb2oauth: give either Keys or KeysAt")
	}
	if settings.KeysAt != "" {
		return KeysAt(settings.KeysAt)
	}
	var shared []*cb2.LocalKey
	for _, text := range settings.Keys {
		if strings.HasPrefix(text, "kcb2.secret.") {
			pair, err := cb2.SecretKeyFromPaserk(text)
			if err != nil {
				return nil, err
			}
			b.pairs = append(b.pairs, pair)
			continue
		}
		key, err := cb2.LocalKeyFromPaserk(text)
		if err != nil {
			return nil, err
		}
		shared = append(shared, key)
	}
	switch {
	case len(shared) == 0:
		return SigningKeys(b.pairs[0], b.pairs[1:]...)
	case len(b.pairs) == 0:
		return SharedKeys(shared[0], shared[1:]...)
	}
	return nil, errors.New("cb2oauth: Keys are all kcb2.local or all kcb2.secret")
}

// FromJWT makes a cb2 token for a service out of a provider's JWT.
func (b *Bridge) FromJWT(ctx context.Context, jwt, service string, options ...Options) (string, error) {
	if b.exchange == nil {
		return "", errors.New("cb2oauth: Trust names no login provider")
	}
	given := only(options)
	made, err := b.exchange.swap(ctx, bare(jwt), service, given.Scope, given.Checks, given.Change)
	return made.Token, err
}

// ToJWT makes a JWT for a partner out of a cb2 token.
func (b *Bridge) ToJWT(ctx context.Context, token, partner string, options ...Options) (string, error) {
	if b.handOut == nil {
		return "", errNoSigning
	}
	given := only(options)
	made, err := b.handOut.swap(ctx, bare(token), partner, given.Scope, given.Rules, given.Change)
	return made.Token, err
}

var errNoSigning = errors.New("cb2oauth: Partners and Signing are needed to hand out JWTs")

// Change makes another cb2 token out of one, for the same or another
// service. It ends when the old one does.
func (b *Bridge) Change(ctx context.Context, token, service string, options ...Options) (string, error) {
	given := only(options)
	limits, err := b.limits(service)
	if err != nil {
		return "", err
	}
	old, err := b.tokens.verifyAny(ctx, bare(token), slices.Collect(maps.Keys(b.services)), given.Rules)
	if err != nil {
		return "", err
	}
	names, err := narrowScope(scopeNames(text(old["scope"])), given.Scope, limits.Scopes)
	if err != nil {
		return "", err
	}
	claims := maps.Clone(old)
	origin, exchanged := claims["origin"]
	maps.DeleteFunc(claims, func(name string, _ any) bool { return name == "origin" || slices.Contains(ownClaims, name) })
	draft := &Draft{
		Subject: text(old["sub"]), ClientID: text(old["client_id"]), Scope: scopeNames(names), Lifetime: limits.Lifetime,
		Claims: claims, audience: service,
	}
	if err := draft.changed(ctx, old, b.change, given.Change); err != nil {
		return "", err
	}
	grant := draft.grant()
	grant.NotAfter, grant.Cnf = time.Unix(seconds(old["exp"]), 0), text(old["cnf"])
	if exchanged {
		grant.Claims["origin"] = origin
	}
	made, err := b.tokens.Issue(grant)
	return made.Token, err
}

func (b *Bridge) limits(name string) (Service, error) {
	return service(b.services, name)
}

// Issue makes a cb2 token for a user you signed in yourself. The grant needs
// a Subject and an Audience.
func (b *Bridge) Issue(ctx context.Context, grant Grant) (string, error) {
	limits, err := b.limits(grant.Audience)
	if err != nil {
		return "", err
	}
	names, err := narrowScope(scopeNames(grant.Scope), grant.Scope, limits.Scopes)
	if err != nil {
		return "", err
	}
	draft := &Draft{
		Subject: grant.Subject, ClientID: grant.ClientID, Scope: scopeNames(names), Lifetime: grant.Lifetime,
		Claims: map[string]any{}, audience: grant.Audience,
	}
	maps.Copy(draft.Claims, grant.Claims)
	if draft.ClientID == "" {
		draft.ClientID = "own"
	}
	if draft.Lifetime == 0 {
		draft.Lifetime = limits.Lifetime
	}
	if err := draft.changed(ctx, map[string]any{}, b.change); err != nil {
		return "", err
	}
	made := draft.grant()
	made.NotAfter, made.Cnf = grant.NotAfter, grant.Cnf
	issued, err := b.tokens.Issue(made)
	return issued.Token, err
}

// Open gives the claims of a cb2 token, or of an Authorization header with
// one, for the service that asks.
func (b *Bridge) Open(ctx context.Context, token, service string, options ...Options) (map[string]any, error) {
	given := only(options)
	return b.tokens.Verify(ctx, bare(token), Expect{Audience: service, Scope: given.Scope, Rules: given.Rules})
}

// Introspect is what to tell a service that asks whether a token is good
// (RFC 7662), to be sent as JSON.
func (b *Bridge) Introspect(ctx context.Context, token, service string) (map[string]any, error) {
	return Introspect(ctx, b.tokens, bare(token), service)
}

// Answer answers a request to a token endpoint (RFC 8693) in both directions.
func (b *Bridge) Answer(ctx context.Context, form url.Values, nonce string) (EndpointAnswer, error) {
	return (&TokenEndpoint{Exchange: b.exchange, HandOut: b.handOut}).Answer(ctx, form, nonce)
}

// PublicKeys is the document with your public cb2 keys, for services that
// check cb2.public tokens with KeysAt.
func (b *Bridge) PublicKeys() ([]byte, error) {
	return KeyList(b.pairs...)
}

// JWKS is the public half of your signing key as a JSON Web Key Set, for your
// partners.
func (b *Bridge) JWKS() ([]byte, error) {
	if b.handOut == nil {
		return nil, errNoSigning
	}
	signer, ok := b.signing.Key.(crypto.Signer)
	if !ok {
		return nil, errors.New("cb2oauth: this key does not give its public half")
	}
	entry, err := publicJWK(signer.Public())
	if err != nil {
		return nil, err
	}
	maps.Copy(entry, map[string]string{"kid": b.signing.KeyID, "alg": b.signing.Algorithm, "use": "sig"})
	return json.Marshal(map[string]any{"keys": []any{entry}})
}

func publicJWK(key crypto.PublicKey) (map[string]string, error) {
	encode := base64.RawURLEncoding.EncodeToString
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		point, err := key.Bytes()
		if err != nil {
			return nil, err
		}
		half := (len(point) + 1) / 2
		return map[string]string{"kty": "EC", "crv": key.Curve.Params().Name, "x": encode(point[1:half]), "y": encode(point[half:])}, nil
	case *rsa.PublicKey:
		return map[string]string{"kty": "RSA", "n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes())}, nil
	case ed25519.PublicKey:
		return map[string]string{"kty": "OKP", "crv": "Ed25519", "x": encode(key)}, nil
	}
	return nil, errors.New("cb2oauth: not a key a JWT is signed with")
}

// privateKey reads a key given as a PEM text, PKCS #8, and leaves any other as it is.
func privateKey(key any) (any, error) {
	given, isText := key.(string)
	if !isText {
		return key, nil
	}
	block, _ := pem.Decode([]byte(given))
	if block == nil {
		return nil, errors.New("cb2oauth: the signing key is no PEM text")
	}
	return x509.ParsePKCS8PrivateKey(block.Bytes)
}
