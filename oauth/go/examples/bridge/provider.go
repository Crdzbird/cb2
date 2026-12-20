package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// loginProvider stands in for Google, Auth0, Entra or Keycloak, so that the
// example runs without an account. A real provider signs the user in, makes
// the JWT and publishes its keys; your server does none of this.
type loginProvider struct {
	private *ecdsa.PrivateKey
}

func newKey() *ecdsa.PrivateKey {
	return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
}

func (p loginProvider) keys() json.RawMessage {
	point := must(p.private.PublicKey.Bytes())
	text := base64.RawURLEncoding.EncodeToString
	return must(json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "kid": "login-1", "alg": "ES256", "x": text(point[1:33]), "y": text(point[33:]),
	}}}))
}

func (p loginProvider) signIn(user string) string {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": "https://login.example", "aud": "my-api", "sub": user, "client_id": "web",
		"scope": "read write", "exp": time.Now().Add(10 * time.Minute).Unix(),
	})
	token.Header["typ"], token.Header["kid"] = "at+jwt", "login-1"
	return must(token.SignedString(p.private))
}

// readJWT gives the claims, unchecked, only to show them.
func readJWT(token string) map[string]any {
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(token, claims)
	must(claims, err)
	return claims
}
