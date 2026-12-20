package cb2oauth

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Draft is a token before it is made. A Change alters it in place. What it
// cannot alter is who makes the token, for whom it is, and that it ends with
// the old one.
type Draft struct {
	// Subject is the user.
	Subject string
	// ClientID is the client the token is given to.
	ClientID string
	// Scope is what it allows.
	Scope []string
	// Lifetime is how long it lives, the usual when zero.
	Lifetime time.Duration
	// Claims are claims of your own.
	Claims map[string]any

	jwt      bool
	audience string
}

// IsJWT tells whether it becomes a JWT, and not a cb2 token.
func (d *Draft) IsJWT() bool {
	return d.jwt
}

// Audience is the service or partner it is for.
func (d *Draft) Audience() string {
	return d.audience
}

// Change alters a token before it is made. claims are a copy of those of the old
// token, and empty for a new one. An error stops it and goes to the caller.
type Change func(ctx context.Context, draft *Draft, claims map[string]any) error

func (d *Draft) changed(ctx context.Context, claims map[string]any, changes ...Change) error {
	for _, change := range changes {
		if change == nil {
			continue
		}
		if err := change(ctx, d, maps.Clone(claims)); err != nil {
			return err
		}
	}
	if d.Subject == "" {
		return errors.New("cb2oauth: a token needs a subject")
	}
	for name := range d.Claims {
		if slices.Contains(ownClaims, name) {
			return fmt.Errorf("cb2oauth: %s is not a claim of your own", name)
		}
	}
	return nil
}

// grant is what the draft asks for.
func (d *Draft) grant() Grant {
	return Grant{
		Subject: d.Subject, ClientID: d.ClientID, Audience: d.audience, Scope: strings.Join(d.Scope, " "),
		Lifetime: d.Lifetime, Claims: d.Claims,
	}
}
