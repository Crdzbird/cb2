// Command bridge takes tokens in both directions and changes them on the way.
// Run it with: go run ./examples/bridge
package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
	cb2oauth "github.com/Crdzbird/cb2/oauth/go"
)

const partner = "https://partner.example"

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func say(kind string, claims map[string]any) {
	fmt.Printf("  %s from %v: %v, for %v, may %v", kind, claims["iss"], claims["sub"], claims["aud"], claims["scope"])
	if role, has := claims["role"]; has {
		fmt.Printf(", role %v", role)
	}
	fmt.Println()
}

func refusal(err error) string {
	var refused *cb2oauth.Error
	if errors.As(err, &refused) {
		return "refused, " + refused.Reason
	}
	return "accepted"
}

// newBridge runs once, when your server starts. A real provider is one line:
// cb2oauth.Keycloak("https://login.example/realms/main", "my-api").
func newBridge(provider loginProvider) *cb2oauth.Bridge {
	key := must(cb2.GenerateLocalKey())
	defer key.Close()
	return must(cb2oauth.NewBridge(cb2oauth.Settings{
		Issuer: "https://me.example",
		Keys:   []string{must(key.ToPaserk())},
		Trust: []cb2oauth.JWTIssuer{{
			Name: "login", Issuer: "https://login.example", Audience: "my-api", Algorithms: []string{"ES256"}, KeySet: provider.keys(),
		}},
		Services: cb2oauth.Services("orders", "billing"),
		Partners: cb2oauth.Services(partner),
		Signing:  cb2oauth.Signing{Key: newKey(), KeyID: "me-1", Algorithm: "ES256"},
	}))
}

func promote(_ context.Context, draft *cb2oauth.Draft, _ map[string]any) error {
	draft.Subject = "user-1"
	draft.Scope = []string{"read", "print"}
	draft.Claims["role"] = "admin"
	return nil
}

func forPartner(_ context.Context, draft *cb2oauth.Draft, old map[string]any) error {
	draft.Claims["role"] = "guest"
	if old["role"] == "admin" {
		draft.Claims["role"] = "buyer"
	}
	return nil
}

func audit(_ context.Context, draft *cb2oauth.Draft, _ map[string]any) error {
	draft.Claims["role"] = "auditor"
	return nil
}

func main() {
	ctx := context.Background()
	provider := loginProvider{newKey()}
	bridge := newBridge(provider)

	fmt.Println("The JWT of a login provider becomes a cb2 token of yours")
	jwt := provider.signIn("ana")
	token := must(bridge.FromJWT(ctx, jwt, "orders", cb2oauth.Options{Scope: "read"}))
	say("in:  JWT", readJWT(jwt))
	say("out: cb2", must(bridge.Open(ctx, token, "orders")))
	_, err := bridge.Open(ctx, token, "billing")
	fmt.Println("  billing opens it:", refusal(err))
	_, err = bridge.FromJWT(ctx, loginProvider{newKey()}.signIn("ana"), "orders")
	fmt.Println("  a forged JWT:    ", refusal(err))

	fmt.Println("\nThe same, changed on the way")
	changed := must(bridge.FromJWT(ctx, jwt, "orders", cb2oauth.Options{Change: promote}))
	say("out: cb2", must(bridge.Open(ctx, changed, "orders")))

	fmt.Println("\nA cb2 token becomes a JWT for a partner, changed on the way")
	say("out: JWT", readJWT(must(bridge.ToJWT(ctx, changed, partner, cb2oauth.Options{Scope: "read", Change: forPartner}))))

	fmt.Println("\nA cb2 token becomes one for another service")
	other := must(bridge.Change(ctx, changed, "billing", cb2oauth.Options{Scope: "read", Change: audit}))
	say("out: cb2", must(bridge.Open(ctx, other, "billing")))

	fmt.Println("\nYour own login makes a cb2 token")
	ben := must(bridge.Issue(ctx, cb2oauth.Grant{Subject: "ben", Audience: "orders", Scope: "read"}))
	say("out: cb2", must(bridge.Open(ctx, "Bearer "+ben, "orders")))
	if must(bridge.Introspect(ctx, ben, "orders"))["active"] == true {
		fmt.Println("  orders asks about it:  active")
	}
	if must(bridge.Introspect(ctx, ben, "billing"))["active"] == false {
		fmt.Println("  billing asks about it: not active")
	}

	fmt.Println("\nA request to your token endpoint")
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {jwt},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":           {"orders"},
	}
	good := must(bridge.Answer(ctx, form, ""))
	fmt.Printf("  for orders:  %d, %v %.9s\n", good.Status, good.Body["token_type"], good.Body["access_token"])
	form.Set("audience", "payroll")
	bad := must(bridge.Answer(ctx, form, ""))
	fmt.Printf("  for payroll: %d, %v\n", bad.Status, bad.Body["error"])
}
