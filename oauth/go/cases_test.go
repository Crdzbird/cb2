package cb2oauth

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
)

// cases are those every implementation of docs/OAUTH.md answers the same way.
type cases struct {
	Now     int64 `json:"now"`
	Issuers []struct {
		Issuer        string          `json:"issuer"`
		Audience      string          `json:"audience"`
		Algorithms    []string        `json:"algorithms"`
		Type          string          `json:"type"`
		Accepts       string          `json:"accepts"`
		Clients       []string        `json:"clients"`
		Scopes        []string        `json:"scopes"`
		SubjectPrefix string          `json:"subject_prefix"`
		JWKS          json.RawMessage `json:"jwks"`
	} `json:"issuers"`
	JWTs []struct {
		Name   string `json:"name"`
		Token  string `json:"token"`
		Checks struct {
			Nonce string `json:"nonce"`
			Kind  string `json:"kind"`
		} `json:"checks"`
		Refused  string `json:"refused"`
		Accepted struct {
			Subject  string   `json:"subject"`
			ClientID string   `json:"client_id"`
			Scope    []string `json:"scope"`
		} `json:"accepted"`
	} `json:"jwts"`
	Services map[string]struct {
		Scopes   []string `json:"scopes"`
		Lifetime int      `json:"lifetime"`
	} `json:"services"`
	Exchange []struct {
		Name      string `json:"name"`
		JWT       string `json:"jwt"`
		Audience  string `json:"audience"`
		Asked     string `json:"asked"`
		Scope     string `json:"scope"`
		ExpiresIn int64  `json:"expires_in"`
		Error     string `json:"error"`
	} `json:"exchange"`
	AccessTokens struct {
		LocalKey  string `json:"local_key"`
		PublicKey string `json:"public_key"`
		Tokens    []struct {
			Name    string            `json:"name"`
			Token   string            `json:"token"`
			Refused string            `json:"refused"`
			Claims  map[string]string `json:"claims"`
		} `json:"tokens"`
	} `json:"access_tokens"`
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func readCases(t *testing.T) (*cases, func() time.Time) {
	t.Helper()
	var all cases
	if err := json.Unmarshal(must(os.ReadFile("../vectors/cases.json")), &all); err != nil {
		t.Fatal(err)
	}
	return &all, func() time.Time { return time.Unix(all.Now, 0) }
}

func (c *cases) verifier(clock func() time.Time) *JWTVerifier {
	var issuers []JWTIssuer
	for _, given := range c.Issuers {
		issuer := JWTIssuer{
			Issuer: given.Issuer, Audience: given.Audience, Algorithms: given.Algorithms, Type: given.Type, KeySet: given.JWKS,
			Subject: func(claims map[string]any) string { return given.SubjectPrefix + text(claims["sub"]) },
		}
		if given.Accepts == "id_token" {
			issuer.Accepts, issuer.Clients = IDToken, given.Clients
			issuer.Scopes = func(map[string]any) []string { return given.Scopes }
		}
		issuers = append(issuers, issuer)
	}
	verifier := must(NewJWTVerifier(issuers...))
	verifier.clock = clock
	return verifier
}

func (c *cases) tokens(clock func() time.Time) (local, signed *AccessTokens) {
	local = must(NewAccessTokens("https://me.example", must(SharedKeys(must(cb2.LocalKeyFromPaserk(c.AccessTokens.LocalKey))))))
	signed = must(NewAccessTokens("https://me.example", must(CheckingKeys(must(cb2.PublicKeyFromPaserk(c.AccessTokens.PublicKey))))))
	local.clock, signed.clock = clock, clock
	return local, signed
}

func wantRefusal(t *testing.T, err error, code, reason string) {
	t.Helper()
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != code || (reason != "" && refused.Reason != reason) {
		t.Fatalf("got %v, want %s: %s", err, code, reason)
	}
}

func TestCasesJWT(t *testing.T) {
	all, clock := readCases(t)
	verifier := all.verifier(clock)
	for _, entry := range all.JWTs {
		t.Run(entry.Name, func(t *testing.T) {
			kind := map[string]Kind{"access_token": AccessToken, "id_token": IDToken}[entry.Checks.Kind]
			found, err := verifier.Verify(t.Context(), entry.Token, JWTChecks{Nonce: entry.Checks.Nonce, Kind: kind})
			if entry.Refused != "" {
				wantRefusal(t, err, "invalid_token", entry.Refused)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := entry.Accepted
			if found.Subject != want.Subject || found.ClientID != want.ClientID || !reflect.DeepEqual(found.Scope, want.Scope) {
				t.Errorf("got %+v, want %+v", found, want)
			}
		})
	}
}

func TestCasesExchange(t *testing.T) {
	all, clock := readCases(t)
	local, _ := all.tokens(clock)
	services := map[string]Service{}
	for name, limits := range all.Services {
		services[name] = Service{Scopes: limits.Scopes, Lifetime: time.Duration(limits.Lifetime) * time.Second}
	}
	exchange := must(NewExchange(all.verifier(clock), local, services, "email"))
	jwts := map[string]string{}
	for _, entry := range all.JWTs {
		jwts[entry.Name] = entry.Token
	}
	for _, entry := range all.Exchange {
		t.Run(entry.Name, func(t *testing.T) {
			made, err := exchange.Exchange(t.Context(), jwts[entry.JWT], entry.Audience, entry.Asked, JWTChecks{})
			if entry.Error != "" {
				wantRefusal(t, err, entry.Error, "")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			claims := must(local.Verify(t.Context(), made.Token, Expect{Audience: entry.Audience}))
			if made.Scope != entry.Scope || int64(made.ExpiresIn.Seconds()) != entry.ExpiresIn || seconds(claims["exp"]) != all.Now+entry.ExpiresIn {
				t.Errorf("got %+v, want %+v", made, entry)
			}
			_, old, _ := unverified(jwts[entry.JWT])
			origin := claims["origin"].(map[string]any)
			if origin["iss"] != old["iss"] || text(origin["jti"]) != text(old["jti"]) || claims["email"] != "user@example.com" {
				t.Errorf("claims %v", claims)
			}
		})
	}
}

func TestCasesAccessTokens(t *testing.T) {
	all, clock := readCases(t)
	local, signed := all.tokens(clock)
	for _, entry := range all.AccessTokens.Tokens {
		t.Run(entry.Name, func(t *testing.T) {
			tokens := local
			if strings.HasPrefix(entry.Token, "cb2.public.") {
				tokens = signed
			}
			claims, err := tokens.Verify(t.Context(), entry.Token, Expect{Audience: "orders", Scope: "read"})
			answer := must(Introspect(t.Context(), tokens, entry.Token, "orders"))
			if entry.Refused != "" {
				wantRefusal(t, err, "invalid_token", entry.Refused)
				if !reflect.DeepEqual(answer, map[string]any{"active": false}) {
					t.Errorf("introspection says %v", answer)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"sub", "client_id", "scope", "exp"} {
				if claims[name] != entry.Claims[name] {
					t.Errorf("%s is %v, want %v", name, claims[name], entry.Claims[name])
				}
			}
			if answer["exp"] != all.Now+900 {
				t.Errorf("introspection says %v", answer)
			}
		})
	}
}
