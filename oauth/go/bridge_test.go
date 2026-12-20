package cb2oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
	"github.com/golang-jwt/jwt/v5"
)

var partnerPEM = func() string {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))}))
}()

func keyText() string {
	return must(must(cb2.GenerateLocalKey()).ToPaserk())
}

func pairText() string {
	return must(must(cb2.GenerateSecretKey()).ToPaserk())
}

func settings() Settings {
	trusted := issuer()
	trusted.Name = "login"
	return Settings{
		Issuer: me, Keys: []string{keyText()}, Trust: []JWTIssuer{trusted}, Services: Services("orders", "billing"),
		Partners: Services(partner), Signing: Signing{Key: partnerPEM, KeyID: "me-1", Algorithm: "ES256"},
	}
}

func readOut(t *testing.T, bridge *Bridge, token string) jwt.MapClaims {
	t.Helper()
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(must(bridge.JWKS()), &set); err != nil {
		t.Fatal(err)
	}
	keys := must(readJWKs(me)(set.Keys))
	parsed, err := jwt.Parse(token, func(token *jwt.Token) (any, error) { return keys[text(token.Header["kid"])].public, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithAudience(partner), jwt.WithIssuer(me))
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Claims.(jwt.MapClaims)
}

func wantClaims(t *testing.T, claims map[string]any, want map[string]any) {
	t.Helper()
	for name, value := range want {
		if !reflect.DeepEqual(claims[name], value) {
			t.Errorf("%s is %v, want %v", name, claims[name], value)
		}
	}
}

func TestBridgeThereAndBack(t *testing.T) {
	own := must(NewBridge(settings()))
	token := must(own.FromJWT(t.Context(), "Bearer "+signedJWT("1", nil), "orders", Options{Scope: "read"}))
	claims := must(own.Open(t.Context(), "bearer "+token, "orders", Options{Scope: "read"}))
	wantClaims(t, claims, map[string]any{"sub": "login|user-1", "scope": "read", "client_id": "web"})
	out := readOut(t, own, must(own.ToJWT(t.Context(), token, partner)))
	wantClaims(t, out, map[string]any{"sub": "login|user-1", "scope": "read"})
}

func TestBridgeChangesATokenInEitherDirection(t *testing.T) {
	given := settings()
	var seen []string
	given.Change = func(_ context.Context, draft *Draft, claims map[string]any) error {
		seen = append(seen, text(claims["sub"]))
		draft.Claims["tenant"] = "acme"
		return nil
	}
	own := must(NewBridge(given))
	token := must(own.FromJWT(t.Context(), signedJWT("1", nil), "orders", Options{Change: func(_ context.Context, draft *Draft, _ map[string]any) error {
		draft.Subject, draft.Scope, draft.Lifetime = "ana", []string{"read", "print"}, time.Minute
		draft.Claims["role"] = "admin"
		return nil
	}}))
	claims := must(own.Open(t.Context(), token, "orders", Options{Scope: "read print"}))
	wantClaims(t, claims, map[string]any{"sub": "ana", "tenant": "acme", "role": "admin"})
	if left := seconds(claims["exp"]) - time.Now().Unix(); left > 60 {
		t.Errorf("it lives %d seconds", left)
	}
	out := readOut(t, own, must(own.ToJWT(t.Context(), token, partner, Options{Change: func(_ context.Context, draft *Draft, claims map[string]any) error {
		if !draft.IsJWT() || draft.Audience() != partner {
			return errors.New("not for the partner")
		}
		draft.Claims["role"] = claims["role"]
		return nil
	}})))
	wantClaims(t, out, map[string]any{"tenant": "acme", "role": "admin"})
	if !reflect.DeepEqual(seen, []string{"user-1", "ana"}) {
		t.Errorf("seen %v", seen)
	}
}

func TestBridgeMakesAnotherTokenThatNeverLivesLonger(t *testing.T) {
	own := must(NewBridge(settings()))
	token := must(own.Issue(t.Context(), Grant{
		Subject: "ben", Audience: "orders", Scope: "read write", Lifetime: 100 * time.Second, Claims: map[string]any{"role": "ops"},
	}))
	other := must(own.Change(t.Context(), token, "billing", Options{Scope: "read", Change: func(_ context.Context, draft *Draft, _ map[string]any) error {
		draft.Lifetime, draft.Claims["reason"] = time.Hour, "refund"
		return nil
	}}))
	claims := must(own.Open(t.Context(), other, "billing"))
	wantClaims(t, claims, map[string]any{"sub": "ben", "scope": "read", "role": "ops", "reason": "refund"})
	if left := seconds(claims["exp"]) - time.Now().Unix(); left > 100 {
		t.Errorf("it lives %d seconds", left)
	}
	tied := must(own.Issue(t.Context(), Grant{Subject: "ben", Audience: "orders", Cnf: keyText()}))
	_, err := own.Change(t.Context(), tied, "orders")
	wantRefusal(t, err, "invalid_token", "missing_proof")
}

func TestWhatAChangeCannotDo(t *testing.T) {
	own := must(NewBridge(settings()))
	puts := func(name string) Options {
		return Options{Change: func(_ context.Context, draft *Draft, _ map[string]any) error {
			draft.Claims[name] = "x"
			return nil
		}}
	}
	for _, name := range []string{"iss", "aud", "exp", "sub", "cnf"} {
		if _, err := own.FromJWT(t.Context(), signedJWT("1", nil), "orders", puts(name)); err == nil {
			t.Errorf("a change puts in %s", name)
		}
	}
	longer := Options{Change: func(_ context.Context, draft *Draft, old map[string]any) error {
		draft.Lifetime, old["exp"] = 1000*time.Hour, "2099-01-01T00:00:00Z"
		return nil
	}}
	token := must(own.FromJWT(t.Context(), signedJWT("1", nil), "orders", longer))
	end := must(own.Open(t.Context(), token, "orders"))["exp"]
	wantClaims(t, must(own.Open(t.Context(), must(own.Change(t.Context(), token, "billing", longer)), "billing")), map[string]any{"exp": end})
	if out := readOut(t, own, must(own.ToJWT(t.Context(), token, partner, longer))); out["exp"].(float64) > float64(seconds(end)) {
		t.Errorf("the JWT ends at %v", out["exp"])
	}
	if left := seconds(must(own.Open(t.Context(), token, "orders"))["exp"]) - time.Now().Unix(); left > 600 {
		t.Errorf("it lives %d seconds", left)
	}
	if _, err := own.ToJWT(t.Context(), token, partner, puts("aud")); err == nil {
		t.Error("a change puts in aud")
	}
	blocked := errors.New("blocked")
	_, err := own.FromJWT(t.Context(), signedJWT("1", nil), "orders", Options{Change: func(context.Context, *Draft, map[string]any) error { return blocked }})
	if !errors.Is(err, blocked) {
		t.Errorf("got %v", err)
	}
}

func TestRefusalsHaveAStatus(t *testing.T) {
	own := must(NewBridge(settings()))
	ctx := t.Context()
	token := must(own.Issue(ctx, Grant{Subject: "ben", Audience: "orders", Scope: "read"}))
	_, elsewhere := own.Open(ctx, token, "billing")
	_, more := own.Open(ctx, token, "orders", Options{Scope: "write"})
	_, nothing := own.Open(ctx, "", "orders")
	_, stranger := own.ToJWT(ctx, token, "https://stranger.example")
	_, unnamed := own.Issue(ctx, Grant{Subject: "ben", Audience: "payroll"})
	for _, want := range []struct {
		err          error
		code, reason string
		status       int
	}{
		{elsewhere, "invalid_token", "audience_mismatch", http.StatusUnauthorized},
		{more, "insufficient_scope", "scope", http.StatusForbidden},
		{nothing, "invalid_token", "invalid", http.StatusUnauthorized},
		{stranger, "invalid_target", "audience", http.StatusBadRequest},
		{unnamed, "invalid_target", "audience", http.StatusBadRequest},
	} {
		wantRefusal(t, want.err, want.code, want.reason)
		var refused *Error
		if errors.As(want.err, &refused) && refused.Status() != want.status {
			t.Errorf("%v has status %d", want.err, refused.Status())
		}
	}
}

func TestBridgeAnswersBothWays(t *testing.T) {
	given := settings()
	given.Change = func(_ context.Context, draft *Draft, _ map[string]any) error {
		draft.Claims["via"] = "endpoint"
		return nil
	}
	own := must(NewBridge(given))
	form := url.Values{
		"grant_type": {exchangeGrant}, "subject_token": {signedJWT("1", nil)}, "subject_token_type": {typeAccess}, "audience": {"orders"},
	}
	made := text(must(own.Answer(t.Context(), form, "")).Body["access_token"])
	wantClaims(t, must(own.Open(t.Context(), made, "orders")), map[string]any{"via": "endpoint"})
	form.Set("subject_token", made)
	form.Set("audience", partner)
	form.Set("requested_token_type", typeJWT)
	if answer := must(own.Answer(t.Context(), form, "")); answer.Status != http.StatusOK {
		t.Errorf("got %+v", answer)
	}
	wantClaims(t, must(own.Introspect(t.Context(), made, "orders")), map[string]any{"active": true, "sub": "login|user-1"})
	wantClaims(t, must(own.Introspect(t.Context(), made, "billing")), map[string]any{"active": false})
}

func TestBridgeKeys(t *testing.T) {
	old, recent := pairText(), pairText()
	given := settings()
	given.Keys = []string{old}
	token := must(must(NewBridge(given)).Issue(t.Context(), Grant{Subject: "ben", Audience: "orders"}))
	given.Keys = []string{recent, old}
	own := must(NewBridge(given))
	wantClaims(t, must(own.Open(t.Context(), token, "orders")), map[string]any{"sub": "ben"})
	var list struct{ Keys []listedKey }
	if err := json.Unmarshal(must(own.PublicKeys()), &list); err != nil || len(list.Keys) != 2 {
		t.Errorf("published %v", list)
	}
	for name, change := range map[string]func(*Settings){
		"no key":       func(s *Settings) { s.Keys = nil },
		"another text": func(s *Settings) { s.Keys = []string{"secret"} },
		"two kinds":    func(s *Settings) { s.Keys = []string{keyText(), pairText()} },
		"no partners":  func(s *Settings) { s.Partners = nil },
		"no services":  func(s *Settings) { s.Services = nil },
	} {
		wrong := settings()
		change(&wrong)
		if _, err := NewBridge(wrong); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

func TestProviders(t *testing.T) {
	const tenant = "3b2c1d4e-0000-4000-8000-000000000000"
	all := []JWTIssuer{
		Google("1234.apps.googleusercontent.com", "read"), Auth0("https://me.eu.auth0.com/", "api"), Entra(tenant, "api"),
		Keycloak("https://login.example/realms/main/", "api"),
	}
	want := []string{
		"https://accounts.google.com", "https://me.eu.auth0.com/", entraLogin + tenant + "/v2.0", "https://login.example/realms/main",
	}
	for i, one := range all {
		if one.Issuer != want[i] {
			t.Errorf("got %s, want %s", one.Issuer, want[i])
		}
	}
	must(NewJWTVerifier(all...))
	second := Keycloak("https://b.example/realms/x", "api")
	if _, err := NewJWTVerifier(all[3], second); err == nil {
		t.Error("two providers have one name")
	}
	second.Name = "staff"
	must(NewJWTVerifier(all[3], second))
}
