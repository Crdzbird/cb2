package cb2oauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
)

const usualLifetime = 15 * time.Minute

// implicit keeps access tokens apart from other cb2 tokens made with the same key.
var implicit = []byte("cb2-oauth access token")

var ownClaims = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope"}

// Issued is a new token, how long it lives and its scope.
type Issued struct {
	Token     string
	ExpiresIn time.Duration
	Scope     string
}

// Grant is what a new access token is to say.
type Grant struct {
	// Subject is the user.
	Subject string
	// ClientID is the client the token is given to.
	ClientID string
	// Audience is the one service it is for.
	Audience string
	// Scope is what it allows, names separated by one space.
	Scope string
	// Lifetime is how long it lives, 15 minutes when zero.
	Lifetime time.Duration
	// NotAfter is a time it may not outlive, when not zero.
	NotAfter time.Time
	// Cnf is the kcb2 text of the key it is tied to, see docs/SENDER_CONSTRAINT.md.
	Cnf string
	// Claims are claims of your own.
	Claims map[string]any
}

// Expect is what a service asks of an access token.
type Expect struct {
	// Audience is the service that checks. Required.
	Audience string
	// Scope names what the token has to allow, separated by one space.
	Scope string
	// Rules has the proof, request and replay check of a token tied to a
	// client. Its issuer, audience and time are set here.
	Rules cb2.Rules
}

// AccessTokens issues and checks OAuth access tokens in the cb2 format.
type AccessTokens struct {
	issuer string
	keys   *Keys
	clock  func() time.Time
}

// NewAccessTokens makes the access tokens of one issuer, which is you.
func NewAccessTokens(issuer string, keys *Keys) (*AccessTokens, error) {
	if issuer == "" || keys == nil {
		return nil, errors.New("cb2oauth: an issuer and keys are required")
	}
	return &AccessTokens{issuer: issuer, keys: keys, clock: time.Now}, nil
}

// Issue makes an access token.
func (a *AccessTokens) Issue(grant Grant) (Issued, error) {
	if a.keys.make == nil {
		return Issued{}, errors.New("cb2oauth: these keys can check tokens and not issue them")
	}
	now := a.clock().Truncate(time.Second)
	end := now.Add(usualLifetime)
	if grant.Lifetime != 0 {
		end = now.Add(grant.Lifetime)
	}
	if !grant.NotAfter.IsZero() && grant.NotAfter.Before(end) {
		end = grant.NotAfter.Truncate(time.Second)
	}
	if !end.After(now) {
		return Issued{}, refuse("expired")
	}
	scope := strings.Join(scopeNames(grant.Scope), " ")
	claims := make(map[string]any, len(ownClaims)+len(grant.Claims))
	for name, value := range grant.Claims {
		if slices.Contains(ownClaims, name) {
			return Issued{}, fmt.Errorf("cb2oauth: %s is not a claim of your own", name)
		}
		claims[name] = value
	}
	maps.Copy(claims, map[string]any{
		"iss": a.issuer, "sub": grant.Subject, "aud": grant.Audience, "client_id": grant.ClientID,
		"exp": end.UTC().Format(time.RFC3339), "iat": now.UTC().Format(time.RFC3339), "jti": rand.Text(),
	})
	if grant.Cnf != "" {
		claims["cnf"] = grant.Cnf
	}
	if scope != "" {
		claims["scope"] = scope
	}
	token, err := a.keys.make(claims, implicit)
	return Issued{Token: token, ExpiresIn: end.Sub(now), Scope: scope}, err
}

// Verify opens an access token and gives its claims. The error is an *Error
// when the token is refused.
func (a *AccessTokens) Verify(ctx context.Context, token string, expect Expect) (map[string]any, error) {
	if expect.Audience == "" {
		return nil, errors.New("cb2oauth: an audience is required")
	}
	rules := expect.Rules
	rules.Audience, rules.AllowAnyAudience = &expect.Audience, false
	claims, err := a.open(ctx, token, rules)
	if err != nil {
		return nil, err
	}
	has := scopeNames(text(claims["scope"]))
	for _, name := range scopeNames(expect.Scope) {
		if !slices.Contains(has, name) {
			return nil, &Error{Code: "insufficient_scope", Reason: "scope"}
		}
	}
	return claims, nil
}

// verifyAny opens a token made for any of several audiences.
func (a *AccessTokens) verifyAny(ctx context.Context, token string, audiences []string, rules cb2.Rules) (map[string]any, error) {
	rules.Audience, rules.AllowAnyAudience = nil, true
	claims, err := a.open(ctx, token, rules)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(audiences, text(claims["aud"])) {
		return nil, refuse("audience_mismatch")
	}
	return claims, nil
}

func (a *AccessTokens) open(ctx context.Context, token string, rules cb2.Rules) (map[string]any, error) {
	id, named, err := cb2.PeekKeyID(token)
	if err != nil || !named {
		return nil, &Error{Code: "invalid_token", Reason: "invalid", Err: err}
	}
	open, found, err := a.keys.find(ctx, id)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, refuse("invalid")
	}
	now := a.clock().Unix()
	rules.Issuer, rules.AllowAnyIssuer, rules.Now = &a.issuer, false, &now
	claims, err := open(token, rules, implicit)
	return claims, refusal(err)
}

// refusal tells a token that is refused from a mistake in the call.
func refusal(err error) error {
	var verdict *cb2.Error
	mistake := errors.Is(err, cb2.ErrArgument) || errors.Is(err, cb2.ErrRulesIncomplete) || errors.Is(err, cb2.ErrInternal)
	if mistake || !errors.As(err, &verdict) {
		return err
	}
	return &Error{Code: "invalid_token", Reason: cb2.ErrorName(verdict.Code), Err: err}
}

// text gives a value that is a text, and nothing for any other.
func text(value any) string {
	found, _ := value.(string)
	return found
}
