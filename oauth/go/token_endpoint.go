package cb2oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
)

const (
	exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenType     = "urn:ietf:params:oauth:token-type:"
	typeAccess    = tokenType + "access_token"
	typeJWT       = tokenType + "jwt"
)

var kinds = map[string]Kind{typeAccess: AccessToken, tokenType + "id_token": IDToken, typeJWT: 0}

// TokenEndpoint is ways 1 and 3 at a token endpoint (RFC 8693). You
// authenticate the client before. Either may be nil; with both,
// requested_token_type chooses.
type TokenEndpoint struct {
	Exchange *Exchange
	HandOut  *HandOut
}

// EndpointAnswer has the status and the body, to be sent as JSON. Refusal is
// for your log.
type EndpointAnswer struct {
	Status  int
	Body    map[string]any
	Refusal *Error
}

// Answer answers a request, of which form is the parsed body. nonce is the
// one of the login an ID token is from, or empty.
func (t *TokenEndpoint) Answer(ctx context.Context, form url.Values, nonce string) (EndpointAnswer, error) {
	asked := typeAccess
	if form.Has("requested_token_type") {
		asked = form.Get("requested_token_type")
	}
	made, err := t.swap(ctx, form, asked, nonce)
	var refused *Error
	switch {
	case errors.As(err, &refused):
		return refusedAnswer(refused), nil
	case err != nil:
		return EndpointAnswer{}, err
	}
	body := map[string]any{
		"access_token": made.Token, "issued_token_type": asked, "token_type": "Bearer",
		"expires_in": int64(made.ExpiresIn.Seconds()),
	}
	if made.Scope != "" {
		body["scope"] = made.Scope
	}
	return EndpointAnswer{Status: http.StatusOK, Body: body}, nil
}

func refusedAnswer(refused *Error) EndpointAnswer {
	code, status := refused.Code, http.StatusBadRequest
	switch code {
	case "invalid_token":
		code = "invalid_grant"
	case "temporarily_unavailable":
		status = http.StatusServiceUnavailable
	}
	return EndpointAnswer{Status: status, Body: map[string]any{"error": code}, Refusal: refused}
}

func (t *TokenEndpoint) swap(ctx context.Context, form url.Values, asked, nonce string) (Issued, error) {
	if !wellFormed(form) {
		return Issued{}, &Error{Code: "invalid_request", Reason: "parameters"}
	}
	given, token, scope := form.Get("subject_token_type"), form.Get("subject_token"), form.Get("scope")
	audience := form.Get("audience") + form.Get("resource")
	kind, known := kinds[given]
	switch {
	case asked == typeJWT && given == typeAccess && t.HandOut != nil:
		return t.HandOut.Exchange(ctx, token, audience, scope, cb2.Rules{})
	case asked == typeAccess && known && t.Exchange != nil:
		return t.Exchange.Exchange(ctx, token, audience, scope, JWTChecks{Kind: kind, Nonce: nonce})
	}
	return Issued{}, &Error{Code: "invalid_request", Reason: "token_type"}
}

func wellFormed(form url.Values) bool {
	for _, values := range form {
		if len(values) != 1 {
			return false
		}
	}
	both := form.Has("audience") && form.Has("resource")
	return !both && !form.Has("actor_token") && form.Get("grant_type") == exchangeGrant && form.Get("subject_token") != ""
}
