package cb2oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
	"github.com/golang-jwt/jwt/v5"
)

const (
	login   = "https://login.example"
	me      = "https://me.example"
	partner = "https://partner.example"
)

var private = must(rsa.GenerateKey(rand.Reader, 2048))

func keySet() []byte {
	encode := base64.RawURLEncoding.EncodeToString
	return fmt.Appendf(nil, `{"keys":[{"kty":"RSA","kid":"1","alg":"RS256","n":%q,"e":%q}]}`,
		encode(private.N.Bytes()), encode(big.NewInt(int64(private.E)).Bytes()))
}

func signedJWT(kid string, change map[string]any) string {
	claims := jwt.MapClaims{
		"iss": login, "aud": "me", "sub": "user-1", "client_id": "web", "scope": "read write",
		"exp": time.Now().Add(10 * time.Minute).Unix(),
	}
	maps.Copy(claims, change)
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"], token.Header["kid"] = "at+jwt", kid
	return must(token.SignedString(private))
}

func issuer() JWTIssuer {
	return JWTIssuer{Issuer: login, Audience: "me", Algorithms: []string{"RS256"}, KeySet: keySet()}
}

func own() *AccessTokens {
	return must(NewAccessTokens(me, must(SharedKeys(must(cb2.GenerateLocalKey())))))
}

type lists struct {
	*httptest.Server

	hits   atomic.Int32
	status atomic.Int32
	keys   atomic.Pointer[[]byte]
}

func serve(t *testing.T) *lists {
	t.Helper()
	l := &lists{}
	l.status.Store(http.StatusOK)
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.hits.Add(1)
		w.Header().Set("Location", "/jwks")
		w.WriteHeader(int(l.status.Load()))
		if r.URL.Path == "/jwks" {
			_, _ = w.Write(keySet())
			return
		}
		_, _ = w.Write(*l.keys.Load())
	}))
	t.Cleanup(l.Close)
	return l
}

func (l *lists) verifier() *JWTVerifier {
	from := issuer()
	from.KeySet, from.KeysAt = nil, l.URL+"/jwks"
	return must(NewJWTVerifier(from))
}

func TestMadeUpKeyNamesDoNotFetchTheListAgain(t *testing.T) {
	server := serve(t)
	verifier := server.verifier()
	if _, err := verifier.Verify(t.Context(), signedJWT("1", nil), JWTChecks{}); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		_, err := verifier.Verify(t.Context(), signedJWT(fmt.Sprint("made-up-", i), nil), JWTChecks{})
		wantRefusal(t, err, "invalid_token", "signature")
	}
	if hits := server.hits.Load(); hits != 1 {
		t.Errorf("%d fetches", hits)
	}
}

func TestAProviderThatIsDownIsNoFaultOfTheToken(t *testing.T) {
	server := serve(t)
	for _, status := range []int32{http.StatusInternalServerError, http.StatusFound} {
		server.status.Store(status)
		_, err := server.verifier().Verify(t.Context(), signedJWT("1", nil), JWTChecks{})
		wantRefusal(t, err, "temporarily_unavailable", "keys")
	}
}

func TestWhatIsUnsafeIsRefusedAtTheStart(t *testing.T) {
	for name, change := range map[string]func(*JWTIssuer){
		"HS256":          func(i *JWTIssuer) { i.Algorithms = []string{"HS256"} },
		"none":           func(i *JWTIssuer) { i.Algorithms = []string{"none"} },
		"no algorithms":  func(i *JWTIssuer) { i.Algorithms = nil },
		"no audience":    func(i *JWTIssuer) { i.Audience = "" },
		"no keys":        func(i *JWTIssuer) { i.KeySet = nil },
		"plain http":     func(i *JWTIssuer) { i.KeySet, i.KeysAt = nil, "http://login.example/jwks" },
		"a file":         func(i *JWTIssuer) { i.KeySet, i.KeysAt = nil, "file:///etc/passwd" },
		"scopes for all": func(i *JWTIssuer) { i.Scopes = func(map[string]any) []string { return nil } },
	} {
		given := issuer()
		change(&given)
		if _, err := NewJWTVerifier(given); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	other := issuer()
	other.Issuer = "https://other.example"
	if _, err := NewJWTVerifier(issuer(), other); err == nil {
		t.Error("two issuers without a mapping are accepted")
	}
	secret := Signing{Issuer: me, Key: []byte("secret"), KeyID: "1", Algorithm: "HS256"}
	if _, err := NewHandOut(own(), []string{"orders"}, secret, Services(partner)); err == nil {
		t.Error("a shared secret is accepted for signing")
	}
}

func TestATokenTiedToAClientNeedsTheWordOfTheCaller(t *testing.T) {
	exchange := must(NewExchange(must(NewJWTVerifier(issuer())), own(), Services("orders")))
	tied := signedJWT("1", map[string]any{"cnf": map[string]any{"jkt": "x"}})
	_, err := exchange.Exchange(t.Context(), tied, "orders", "", JWTChecks{})
	wantRefusal(t, err, "invalid_token", "sender_constrained")
	if _, err := exchange.Exchange(t.Context(), tied, "orders", "", JWTChecks{ProofChecked: true}); err != nil {
		t.Error(err)
	}
}

func TestServicesFollowAChangeOfKeys(t *testing.T) {
	server := serve(t)
	first, second := must(cb2.GenerateSecretKey()), must(cb2.GenerateSecretKey())
	list := must(KeyList(first))
	server.keys.Store(&list)
	remote := must(newRemoteKeys(server.URL+"/keys", readKeyList))
	now := time.Now()
	remote.clock = func() time.Time { return now }
	service := must(NewAccessTokens(me, &Keys{find: remote.find}))
	grant := Grant{Subject: "u", ClientID: "web", Audience: "orders"}
	old := must(must(NewAccessTokens(me, must(SigningKeys(first)))).Issue(grant)).Token
	recent := must(must(NewAccessTokens(me, must(SigningKeys(second, first)))).Issue(grant)).Token
	must(service.Verify(t.Context(), old, Expect{Audience: "orders"}))
	_, err := service.Verify(t.Context(), recent, Expect{Audience: "orders"})
	wantRefusal(t, err, "invalid_token", "invalid")
	if hits := server.hits.Load(); hits != 1 {
		t.Errorf("%d fetches", hits)
	}
	list = must(KeyList(second, first))
	server.keys.Store(&list)
	now = now.Add(31 * time.Second)
	for _, token := range []string{recent, old} {
		if _, err := service.Verify(t.Context(), token, Expect{Audience: "orders"}); err != nil {
			t.Error(err)
		}
	}
	if _, err := service.Issue(grant); err == nil {
		t.Error("public keys issue a token")
	}
}

func TestHandOut(t *testing.T) {
	tokens := own()
	signing := Signing{Issuer: me, Key: private, KeyID: "1", Algorithm: "RS256"}
	way := must(NewHandOut(tokens, []string{"orders"}, signing, map[string]Service{partner: {Scopes: []string{"read"}}}))
	grant := Grant{Subject: "u", ClientID: "web", Audience: "orders", Scope: "read write", Lifetime: 100 * time.Second}
	made := must(way.Exchange(t.Context(), must(tokens.Issue(grant)).Token, partner, "", cb2.Rules{}))
	parsed, err := jwt.Parse(made.Token, func(*jwt.Token) (any, error) { return private.Public(), nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(partner), jwt.WithIssuer(me), jwt.WithExpirationRequired())
	if err != nil {
		t.Fatal(err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	if claims["sub"] != "u" || claims["client_id"] != "web" || claims["scope"] != "read" || parsed.Header["typ"] != "at+jwt" || made.ExpiresIn > 100*time.Second {
		t.Errorf("got %v %v", parsed.Header, claims)
	}
	grant.Audience = "billing"
	_, err = way.Exchange(t.Context(), must(tokens.Issue(grant)).Token, partner, "", cb2.Rules{})
	wantRefusal(t, err, "invalid_token", "audience_mismatch")
}

func TestTokenEndpoint(t *testing.T) {
	tokens := own()
	signing := Signing{Issuer: me, Key: private, KeyID: "1", Algorithm: "RS256"}
	endpoint := TokenEndpoint{
		Exchange: must(NewExchange(must(NewJWTVerifier(issuer())), tokens, Services("orders"))),
		HandOut:  must(NewHandOut(tokens, []string{"orders"}, signing, Services(partner))),
	}
	form := url.Values{
		"grant_type": {exchangeGrant}, "subject_token": {signedJWT("1", nil)}, "subject_token_type": {typeJWT},
		"audience": {"orders"}, "scope": {"read"},
	}
	answer := must(endpoint.Answer(t.Context(), form, ""))
	if answer.Status != http.StatusOK || answer.Body["scope"] != "read" {
		t.Fatalf("got %+v", answer)
	}
	back := maps.Clone(form)
	maps.Copy(back, url.Values{
		"subject_token": {answer.Body["access_token"].(string)}, "subject_token_type": {typeAccess},
		"requested_token_type": {typeJWT}, "audience": {partner},
	})
	if out := must(endpoint.Answer(t.Context(), back, "")); !strings.HasPrefix(text(out.Body["access_token"]), "eyJ") {
		t.Errorf("got %+v", out)
	}
	for _, wrong := range []struct{ name, value, want string }{
		{"subject_token", "nonsense", "invalid_grant"},
		{"subject_token_type", tokenType + "id_token", "invalid_grant"},
		{"audience", "billing", "invalid_target"},
		{"scope", "admin", "invalid_scope"},
		{"grant_type", "password", "invalid_request"},
		{"actor_token", "x", "invalid_request"},
		{"resource", "orders", "invalid_request"},
		{"requested_token_type", tokenType + "refresh_token", "invalid_request"},
	} {
		changed := maps.Clone(form)
		changed.Set(wrong.name, wrong.value)
		if got := must(endpoint.Answer(t.Context(), changed, "")); got.Body["error"] != wrong.want {
			t.Errorf("%s=%s gives %v, want %s", wrong.name, wrong.value, got.Body, wrong.want)
		}
	}
	twice := maps.Clone(form)
	twice["scope"] = []string{"read", "admin"}
	onlyOut := TokenEndpoint{HandOut: endpoint.HandOut}
	for _, got := range []EndpointAnswer{must(endpoint.Answer(t.Context(), twice, "")), must(onlyOut.Answer(t.Context(), form, ""))} {
		if got.Body["error"] != "invalid_request" {
			t.Errorf("got %+v", got)
		}
	}
}

func TestClaimsAndRulesOfYourOwnCannotReplaceThoseOfTheToken(t *testing.T) {
	tokens := own()
	grant := Grant{Subject: "u", ClientID: "web", Audience: "billing", Scope: "read"}
	token := must(tokens.Issue(grant)).Token
	loose := cb2.Rules{AllowAnyAudience: true, AllowAnyIssuer: true}
	_, err := tokens.Verify(t.Context(), token, Expect{Audience: "orders", Rules: loose})
	wantRefusal(t, err, "invalid_token", "audience_mismatch")
	_, err = tokens.Verify(t.Context(), token, Expect{Audience: "billing", Scope: "write"})
	wantRefusal(t, err, "insufficient_scope", "scope")
	grant.Claims = map[string]any{"sub": "admin"}
	var refused *Error
	if _, err := tokens.Issue(grant); err == nil || errors.As(err, &refused) {
		t.Errorf("got %v", err)
	}
}

// TestKeycloak takes real tokens of a Keycloak server; oauth/keycloak/run.sh
// starts it and sets the two variables.
func TestKeycloak(t *testing.T) {
	file, realm := os.Getenv("TOKENS"), os.Getenv("ISSUER")
	if file == "" {
		t.Skip("no Keycloak server")
	}
	var from map[string]map[string]any
	if err := json.Unmarshal(must(os.ReadFile(file)), &from); err != nil {
		t.Fatal(err)
	}
	tokens := own()
	exchange := func(typ string) *Exchange {
		verifier := must(NewJWTVerifier(JWTIssuer{
			Issuer: realm, Audience: "my-api", Algorithms: []string{"RS256"}, Type: typ, KeysAt: realm + "/protocol/openid-connect/certs",
		}))
		return must(NewExchange(verifier, tokens, Services("orders"), "preferred_username"))
	}
	for typ, client := range map[string]string{"JWT": "web", "at+jwt": "rfc9068"} {
		made, err := exchange(typ).Exchange(t.Context(), text(from[client]["access_token"]), "orders", "", JWTChecks{})
		if err != nil {
			t.Fatal(err)
		}
		if claims := must(tokens.Verify(t.Context(), made.Token, Expect{Audience: "orders"})); claims["preferred_username"] != "ana" {
			t.Errorf("claims %v", claims)
		}
		if _, err := exchange(typ).Exchange(t.Context(), text(from[client]["id_token"]), "orders", "", JWTChecks{}); err == nil {
			t.Error("an ID token is exchanged")
		}
	}
	_, err := exchange("JWT").Exchange(t.Context(), text(from["no_audience"]["access_token"]), "orders", "", JWTChecks{})
	wantRefusal(t, err, "invalid_token", "audience")
}
