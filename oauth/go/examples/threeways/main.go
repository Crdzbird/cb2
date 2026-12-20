// Command threeways shows the three ways of cb2oauth, one after the other.
// Run it with: go run ./examples/threeways
package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
	cb2oauth "github.com/Crdzbird/cb2/oauth/go"
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func say(kind string, claims map[string]any) string {
	return fmt.Sprintf("%s from %v: %v, for %v, may %v", kind, claims["iss"], claims["sub"], claims["aud"], claims["scope"])
}

func refusal(err error) string {
	var refused *cb2oauth.Error
	if errors.As(err, &refused) {
		return "refused, " + refused.Reason
	}
	return "accepted"
}

func main() {
	ctx := context.Background()
	provider := loginProvider{newKey()}

	fmt.Println("Way 1: the JWT of a login provider becomes a cb2 token of yours")
	key := must(cb2.GenerateLocalKey())
	defer key.Close()
	tokens := must(cb2oauth.NewAccessTokens("https://me.example", must(cb2oauth.SharedKeys(key))))
	jwts := must(cb2oauth.NewJWTVerifier(cb2oauth.JWTIssuer{
		Issuer: "https://login.example", Audience: "my-api", Algorithms: []string{"ES256"}, KeySet: provider.keys(),
	}))
	exchange := must(cb2oauth.NewExchange(jwts, tokens, cb2oauth.Services("orders", "billing")))

	jwt := provider.signIn("ana")
	ana := must(exchange.Exchange(ctx, jwt, "orders", "read", cb2oauth.JWTChecks{}))
	opened := must(tokens.Verify(ctx, ana.Token, cb2oauth.Expect{Audience: "orders", Scope: "read"}))
	fmt.Println("  in: ", say("JWT", readJWT(jwt)))
	fmt.Println("  out:", say("cb2", opened))
	fmt.Println("  orders opens it:  welcome", opened["sub"])
	_, err := tokens.Verify(ctx, ana.Token, cb2oauth.Expect{Audience: "billing"})
	fmt.Println("  billing opens it:", refusal(err))
	forged := loginProvider{newKey()}.signIn("ana")
	_, err = exchange.Exchange(ctx, forged, "orders", "", cb2oauth.JWTChecks{})
	fmt.Println("  a forged JWT:    ", refusal(err))

	fmt.Println("\nWay 2: your own login server issues cb2")
	ben := must(tokens.Issue(cb2oauth.Grant{Subject: "ben", ClientID: "web", Audience: "orders", Scope: "read"}))
	fmt.Println("  out:", say("cb2", must(tokens.Verify(ctx, ben.Token, cb2oauth.Expect{Audience: "orders"}))))
	answer := must(cb2oauth.Introspect(ctx, tokens, ben.Token, "orders"))
	if answer["active"] == true {
		fmt.Printf("  orders asks about it:  active, %v may %v\n", answer["sub"], answer["scope"])
	}
	answer = must(cb2oauth.Introspect(ctx, tokens, ben.Token, "billing"))
	if answer["active"] == false {
		fmt.Println("  billing asks about it: not active")
	}

	fmt.Println("\nWay 3: a cb2 token becomes a JWT for an outside service")
	signing := cb2oauth.Signing{Issuer: "https://me.example", Key: newKey(), KeyID: "me-1", Algorithm: "ES256"}
	handOut := must(cb2oauth.NewHandOut(tokens, []string{"orders"}, signing, cb2oauth.Services("https://partner.example")))
	out := must(handOut.Exchange(ctx, ana.Token, "https://partner.example", "", cb2.Rules{}))
	fmt.Println("  in: ", say("cb2", opened))
	fmt.Println("  out:", say("JWT", readJWT(out.Token)))

	fmt.Println("\nWay 1 as a request to a token endpoint")
	endpoint := cb2oauth.TokenEndpoint{Exchange: exchange}
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {jwt},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":           {"orders"},
	}
	good := must(endpoint.Answer(ctx, form, ""))
	fmt.Printf("  for orders:  %d, %v %.9s\n", good.Status, good.Body["token_type"], good.Body["access_token"])
	form.Set("audience", "payroll")
	bad := must(endpoint.Answer(ctx, form, ""))
	fmt.Printf("  for payroll: %d, %v\n", bad.Status, bad.Body["error"])
}
