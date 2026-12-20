package cb2oauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

const (
	maxJWTLength    = 16384
	accessTokenType = "at+jwt"
)

var (
	algorithms    = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
	idTokenClaims = []string{"nonce", "at_hash", "c_hash", "s_hash"}
	clientClaims  = []string{"client_id", "azp", "appid", "cid"}
)

// Kind is a kind of token of a login provider.
type Kind int

const (
	// AccessToken is made for your service.
	AccessToken Kind = iota + 1
	// IDToken is made for your client, to sign in.
	IDToken
)

// JWTIssuer is a login provider whose tokens are accepted.
type JWTIssuer struct {
	// Issuer is its exact iss.
	Issuer string
	// Audience is what it writes into aud: the name of your service, or for
	// ID tokens the id of your client.
	Audience string
	// Algorithms are the signatures accepted, such as RS256. The token never
	// chooses.
	Algorithms []string
	// KeysAt is the address of its JSON Web Key Set.
	KeysAt string
	// KeySet is the JSON Web Key Set itself, in place of an address.
	KeySet []byte
	// Accepts says which of its tokens are taken, AccessToken when zero.
	Accepts Kind
	// Type is the typ of its tokens: at+jwt when empty, and JWT for ID tokens.
	Type string
	// Name goes before its users, as in google|123, so that no user of one
	// provider is taken for a user of another.
	Name string
	// Subject makes the subject of your token itself, out of the claims. With
	// more than one issuer each needs this or a Name of its own.
	Subject func(claims map[string]any) string
	// Clients are, for ID tokens, other clients of yours that may stand in
	// azp, such as a phone app.
	Clients []string
	// Scopes gives, for ID tokens, the scopes a user who signed in gets.
	Scopes func(claims map[string]any) []string
}

// JWTChecks is what the caller knows about a JWT.
type JWTChecks struct {
	// ProofChecked says that you checked the proof of a token tied to a
	// client (DPoP or mutual TLS).
	ProofChecked bool
	// Nonce is the one sent with the login an ID token is from.
	Nonce string
	// Kind is the kind of token this has to be, when you know it.
	Kind Kind
}

// VerifiedJWT is what a JWT that passed every check says.
type VerifiedJWT struct {
	Claims   map[string]any
	Issuer   string
	Subject  string
	ClientID string
	Scope    []string

	expires time.Time
}

type provider struct {
	JWTIssuer

	find func(ctx context.Context, id string) (*jwk, bool, error)
}

// JWTVerifier checks the tokens of login providers, which are JWTs, in the
// order docs/OAUTH.md gives.
type JWTVerifier struct {
	issuers map[string]*provider
	clock   func() time.Time
}

// NewJWTVerifier makes a verifier for the providers you name.
func NewJWTVerifier(issuers ...JWTIssuer) (*JWTVerifier, error) {
	all := make(map[string]*provider, len(issuers))
	names := map[string]bool{}
	for _, given := range issuers {
		if names[given.Name] || (len(issuers) > 1 && given.Subject == nil && given.Name == "") {
			return nil, errors.New("cb2oauth: with more than one issuer each needs a Name of its own or Subject, so that no user of one is taken for a user of another")
		}
		names[given.Name] = given.Name != ""
		prepared, err := prepare(given)
		if err != nil {
			return nil, err
		}
		all[given.Issuer] = prepared
	}
	if len(issuers) == 0 || len(all) != len(issuers) {
		return nil, errors.New("cb2oauth: name each issuer once")
	}
	return &JWTVerifier{issuers: all, clock: time.Now}, nil
}

func prepare(given JWTIssuer) (*provider, error) {
	if given.Issuer == "" || given.Audience == "" {
		return nil, errors.New("cb2oauth: an issuer needs its name and an audience")
	}
	unknown := func(name string) bool { return !slices.Contains(algorithms, name) }
	if len(given.Algorithms) == 0 || slices.ContainsFunc(given.Algorithms, unknown) {
		return nil, fmt.Errorf("cb2oauth: name the algorithms of %s: %s", given.Issuer, strings.Join(algorithms, ", "))
	}
	if (given.KeysAt == "") == (given.KeySet == nil) {
		return nil, fmt.Errorf("cb2oauth: %s needs either KeysAt or KeySet", given.Issuer)
	}
	if given.Accepts != IDToken && (given.Clients != nil || given.Scopes != nil) {
		return nil, errors.New("cb2oauth: Clients and Scopes are for an issuer of ID tokens")
	}
	if given.Accepts == 0 {
		given.Accepts = AccessToken
	}
	if given.Type == "" {
		given.Type = map[Kind]string{AccessToken: accessTokenType, IDToken: "jwt"}[given.Accepts]
	}
	given.Type = typeName(given.Type)
	find, err := finder(given)
	return &provider{JWTIssuer: given, find: find}, err
}

func finder(given JWTIssuer) (func(context.Context, string) (*jwk, bool, error), error) {
	if given.KeysAt != "" {
		remote, err := newRemoteKeys(given.KeysAt, readJWKs(given.Issuer))
		if err != nil {
			return nil, err
		}
		return remote.find, nil
	}
	keys, err := readList(given.KeySet, readJWKs(given.Issuer))
	return func(_ context.Context, id string) (*jwk, bool, error) {
		key, found := keys[id]
		return key, found, nil
	}, err
}

// Verify checks a JWT. The error is an *Error when it is refused or the keys
// cannot be fetched.
func (v *JWTVerifier) Verify(ctx context.Context, token string, checks JWTChecks) (*VerifiedJWT, error) {
	if len(token) > maxJWTLength {
		return nil, refuse("too_large")
	}
	header, claims, err := unverified(token)
	if err != nil {
		return nil, &Error{Code: "invalid_token", Reason: "malformed", Err: err}
	}
	issuer, known := v.issuers[text(claims["iss"])]
	if !known {
		return nil, refuse("unknown_issuer")
	}
	if err := issuer.signed(ctx, token, header, checks.Kind); err != nil {
		return nil, err
	}
	expires, reason := v.times(claims)
	if reason == "" && !slices.Contains(texts(claims["aud"]), issuer.Audience) {
		reason = "audience"
	}
	client := ""
	if reason == "" {
		client, reason = issuer.client(claims, checks)
	}
	if reason != "" {
		return nil, refuse(reason)
	}
	subject := text(claims["sub"])
	if issuer.Name != "" {
		subject = issuer.Name + "|" + subject
	}
	if issuer.Subject != nil {
		subject = issuer.Subject(claims)
	}
	return &VerifiedJWT{
		Claims: claims, Issuer: issuer.Issuer, Subject: subject, ClientID: client,
		Scope: issuer.scope(claims), expires: expires,
	}, nil
}

// unverified gives header and claims, read before the signature is checked
// only to find out whose key to use.
func unverified(token string) (header, claims map[string]any, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, errors.New("not three parts")
	}
	if header, err = decode(parts[0]); err != nil {
		return nil, nil, err
	}
	if _, critical := header["crit"]; critical {
		return nil, nil, errors.New("a critical header")
	}
	claims, err = decode(parts[1])
	return header, claims, err
}

// decode reads one JSON object. Numbers stay as they are written.
func decode(part string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var members map[string]any
	if err := decoder.Decode(&members); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) || members == nil || !utf8.Valid(raw) {
		return nil, errors.New("not one JSON object")
	}
	return members, nil
}

// typeName makes application/at+jwt and at+jwt the same type.
func typeName(typ string) string {
	return strings.TrimPrefix(strings.ToLower(typ), "application/")
}

func (p *provider) signed(ctx context.Context, token string, header map[string]any, kind Kind) error {
	algorithm := text(header["alg"])
	if !slices.Contains(p.Algorithms, algorithm) {
		return refuse("algorithm")
	}
	if typeName(text(header["typ"])) != p.Type || (kind != 0 && kind != p.Accepts) {
		return refuse("type")
	}
	id := text(header["kid"])
	if id == "" {
		return refuse("signature")
	}
	key, found, err := p.find(ctx, id)
	if err != nil {
		return err
	}
	if !found || (key.Alg != "" && key.Alg != algorithm) {
		return refuse("signature")
	}
	at := strings.LastIndexByte(token, '.')
	signature, err := base64.RawURLEncoding.DecodeString(token[at+1:])
	if err == nil {
		err = jwt.GetSigningMethod(algorithm).Verify(token[:at], signature, key.public)
	}
	if err != nil {
		return &Error{Code: "invalid_token", Reason: "signature", Err: err}
	}
	return nil
}

func (v *JWTVerifier) times(claims map[string]any) (expires time.Time, reason string) {
	now := float64(v.clock().Unix())
	exp, valid := number(claims["exp"])
	if !valid || exp <= now {
		return time.Time{}, "expired"
	}
	if given, present := claims["nbf"]; present {
		if nbf, valid := number(given); !valid || nbf > now {
			return time.Time{}, "not_yet_valid"
		}
	}
	return time.Unix(int64(min(exp, math.MaxInt32*2)), 0), ""
}

func number(value any) (float64, bool) {
	written, is := value.(json.Number)
	if !is {
		return 0, false
	}
	found, err := written.Float64()
	return found, err == nil
}

// texts gives the texts of a value that is one text or a list.
func texts(value any) []string {
	list, is := value.([]any)
	if !is {
		return []string{text(value)}
	}
	all := make([]string, len(list))
	for i, item := range list {
		all[i] = text(item)
	}
	return all
}

func has(claims map[string]any, names ...string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		_, present := claims[name]
		return present
	})
}

func (p *provider) client(claims map[string]any, checks JWTChecks) (client, reason string) {
	if p.Accepts == IDToken {
		return p.clientOfIDToken(claims, checks.Nonce)
	}
	if p.Type != accessTokenType && (text(claims["typ"]) == "ID" || has(claims, idTokenClaims...)) {
		return "", "id_token"
	}
	for _, name := range clientClaims {
		if client == "" {
			client = text(claims[name])
		}
	}
	switch {
	case client == "" || text(claims["sub"]) == "":
		return "", "missing_claim"
	case has(claims, "cnf") && !checks.ProofChecked:
		return "", "sender_constrained"
	}
	return client, ""
}

func (p *provider) clientOfIDToken(claims map[string]any, nonce string) (client, reason string) {
	client = p.Audience
	if has(claims, "azp") {
		client = text(claims["azp"])
		if client != p.Audience && !slices.Contains(p.Clients, client) {
			return "", "client"
		}
	} else if len(texts(claims["aud"])) > 1 {
		return "", "client"
	}
	switch {
	case has(claims, "scope", "scp") || text(claims["typ"]) == "Bearer":
		return "", "access_token"
	case has(claims, "nonce") != (nonce != "") || text(claims["nonce"]) != nonce:
		return "", "nonce"
	case text(claims["sub"]) == "":
		return "", "missing_claim"
	case has(claims, "cnf"):
		return "", "sender_constrained"
	}
	return client, ""
}

// scope gives the scopes the token has, or for an ID token those a user who
// signed in gets.
func (p *provider) scope(claims map[string]any) []string {
	if p.Accepts == IDToken {
		if p.Scopes == nil {
			return nil
		}
		return p.Scopes(claims)
	}
	given := claims["scope"]
	if given == nil {
		given = claims["scp"]
	}
	return scopeNames(strings.Join(texts(given), " "))
}
