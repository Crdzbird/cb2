package cb2oauth

import (
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
	"github.com/golang-jwt/jwt/v5"
)

const usualHandOut = 5 * time.Minute

// Service is a service tokens may be made for.
type Service struct {
	// Scopes are the scopes its tokens may have, all when nil.
	Scopes []string
	// Lifetime is how long they live, the usual when zero.
	Lifetime time.Duration
}

// Services gives services with no limits of their own.
func Services(names ...string) map[string]Service {
	all := make(map[string]Service, len(names))
	for _, name := range names {
		all[name] = Service{}
	}
	return all
}

var errNoServices = errors.New("cb2oauth: name the services tokens may be made for")

func service(services map[string]Service, name string) (Service, error) {
	found, named := services[name]
	if !named {
		return Service{}, &Error{Code: "invalid_target", Reason: "audience"}
	}
	return found, nil
}

func copyClaims(to, from map[string]any, names []string) {
	for _, name := range names {
		if value, present := from[name]; present {
			to[name] = value
		}
	}
}

// Exchange is way 1: it swaps the JWT of a login provider for a cb2 access
// token of your own.
type Exchange struct {
	// Change may alter a token before it is made. Set it before the first use.
	Change Change

	jwts     *JWTVerifier
	tokens   *AccessTokens
	services map[string]Service
	copied   []string
}

// NewExchange makes an exchange. services are those tokens may be for, by
// name; copied are the names of claims to take along.
func NewExchange(jwts *JWTVerifier, tokens *AccessTokens, services map[string]Service, copied ...string) (*Exchange, error) {
	if len(services) == 0 {
		return nil, errNoServices
	}
	return &Exchange{jwts: jwts, tokens: tokens, services: maps.Clone(services), copied: copied}, nil
}

// Exchange swaps a JWT for a token for audience. scope asks for fewer scopes
// than the JWT has, or is empty for all. The error is an *Error when it is
// refused.
func (e *Exchange) Exchange(ctx context.Context, token, audience, scope string, checks JWTChecks) (Issued, error) {
	return e.swap(ctx, token, audience, scope, checks, nil)
}

func (e *Exchange) swap(ctx context.Context, token, audience, scope string, checks JWTChecks, change Change) (Issued, error) {
	target, err := service(e.services, audience)
	if err != nil {
		return Issued{}, err
	}
	old, err := e.jwts.Verify(ctx, token, checks)
	if err != nil {
		return Issued{}, err
	}
	names, err := narrowScope(old.Scope, scope, target.Scopes)
	if err != nil {
		return Issued{}, err
	}
	origin := map[string]any{"iss": old.Issuer}
	if id := text(old.Claims["jti"]); id != "" {
		origin["jti"] = id
	}
	claims := map[string]any{}
	copyClaims(claims, old.Claims, e.copied)
	draft := &Draft{
		Subject: old.Subject, ClientID: old.ClientID, Scope: scopeNames(names), Lifetime: target.Lifetime,
		Claims: claims, audience: audience,
	}
	if err := draft.changed(ctx, old.Claims, e.Change, change); err != nil {
		return Issued{}, err
	}
	grant := draft.grant()
	grant.NotAfter = old.expires
	if grant.Claims == nil {
		grant.Claims = map[string]any{}
	}
	grant.Claims["origin"] = origin
	return e.tokens.Issue(grant)
}

// Introspect is way 2: what the login server answers to a service that asks
// about a token (RFC 7662), to be sent as JSON. audience is the service that
// asks, which you have authenticated; a token for another one is not active
// to it.
func Introspect(ctx context.Context, tokens *AccessTokens, token, audience string) (map[string]any, error) {
	claims, err := tokens.Verify(ctx, token, Expect{Audience: audience})
	var refused *Error
	if errors.As(err, &refused) && refused.Code == "invalid_token" {
		return map[string]any{"active": false}, nil
	}
	if err != nil {
		return nil, err
	}
	answer := map[string]any{"active": true, "token_type": "Bearer"}
	copyClaims(answer, claims, []string{"iss", "sub", "aud", "jti", "client_id", "scope"})
	for _, name := range []string{"exp", "iat"} {
		answer[name] = seconds(claims[name])
	}
	return answer, nil
}

// seconds reads a time the engine has checked.
func seconds(value any) int64 {
	at, _ := time.Parse(time.RFC3339, text(value))
	return at.Unix()
}

// Signing is how the JWT of a HandOut is signed.
type Signing struct {
	// Issuer is you, as the outside service knows you.
	Issuer string
	// Key is a private key golang-jwt takes for the algorithm.
	Key any
	// KeyID is the kid of its public half in your JSON Web Key Set.
	KeyID string
	// Algorithm is one of a key pair, such as ES256.
	Algorithm string
}

// HandOut is way 3: it swaps a cb2 access token for a short JWT that an
// outside service understands.
type HandOut struct {
	// Change may alter a JWT before it is made. Set it before the first use.
	Change Change

	tokens   *AccessTokens
	accepts  []string
	signing  Signing
	services map[string]Service
	copied   []string
}

// NewHandOut makes a hand-out. accepts are the audiences whose tokens may be
// swapped, services the outside services by name, copied the names of claims
// to take along. Its JWTs live five minutes unless the service says otherwise.
func NewHandOut(tokens *AccessTokens, accepts []string, signing Signing, services map[string]Service, copied ...string) (*HandOut, error) {
	if len(services) == 0 {
		return nil, errNoServices
	}
	if len(accepts) == 0 {
		return nil, errors.New("cb2oauth: name the audiences whose tokens may be swapped")
	}
	if signing.Issuer == "" || signing.KeyID == "" || signing.Key == nil || !slices.Contains(algorithms, signing.Algorithm) {
		return nil, errors.New("cb2oauth: signing needs an issuer, a key, its id and the algorithm of a key pair")
	}
	return &HandOut{tokens: tokens, accepts: slices.Clone(accepts), signing: signing, services: maps.Clone(services), copied: copied}, nil
}

// Exchange swaps a cb2 access token for a JWT for audience. scope asks for
// fewer scopes than the token has, or is empty for all. rules has the proof
// of a token tied to a client.
func (h *HandOut) Exchange(ctx context.Context, token, audience, scope string, rules cb2.Rules) (Issued, error) {
	return h.swap(ctx, token, audience, scope, rules, nil)
}

func (h *HandOut) swap(ctx context.Context, token, audience, scope string, rules cb2.Rules, change Change) (Issued, error) {
	target, err := service(h.services, audience)
	if err != nil {
		return Issued{}, err
	}
	old, err := h.tokens.verifyAny(ctx, token, h.accepts, rules)
	if err != nil {
		return Issued{}, err
	}
	names, err := narrowScope(scopeNames(text(old["scope"])), scope, target.Scopes)
	if err != nil {
		return Issued{}, err
	}
	lifetime := usualHandOut
	if target.Lifetime != 0 {
		lifetime = target.Lifetime
	}
	draft := &Draft{
		Subject: text(old["sub"]), ClientID: text(old["client_id"]), Scope: scopeNames(names), Lifetime: lifetime,
		Claims: map[string]any{}, jwt: true, audience: audience,
	}
	copyClaims(draft.Claims, old, h.copied)
	if err := draft.changed(ctx, old, h.Change, change); err != nil {
		return Issued{}, err
	}
	now := h.tokens.clock().Unix()
	end := min(now+int64(draft.Lifetime.Seconds()), seconds(old["exp"]))
	if end <= now {
		return Issued{}, refuse("expired")
	}
	names = strings.Join(scopeNames(strings.Join(draft.Scope, " ")), " ")
	claims := jwt.MapClaims{}
	maps.Copy(claims, draft.Claims)
	maps.Copy(claims, jwt.MapClaims{
		"iss": h.signing.Issuer, "sub": draft.Subject, "aud": audience, "exp": end, "iat": now,
		"jti": rand.Text(), "client_id": draft.ClientID,
	})
	if names != "" {
		claims["scope"] = names
	}
	made := jwt.NewWithClaims(jwt.GetSigningMethod(h.signing.Algorithm), claims)
	made.Header["typ"], made.Header["kid"] = accessTokenType, h.signing.KeyID
	signed, err := made.SignedString(h.signing.Key)
	return Issued{Token: signed, ExpiresIn: time.Duration(end-now) * time.Second, Scope: names}, err
}
