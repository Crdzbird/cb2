package cb2oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"strings"
)

const (
	anyTenant  = "{tenantid}"
	minRSABits = 2048
)

var tenant = regexp.MustCompile(`\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z`)

// jwk is a public key of a provider in a JSON Web Key Set.
type jwk struct {
	Kty    string  `json:"kty"`
	Use    string  `json:"use"`
	Kid    string  `json:"kid"`
	Alg    string  `json:"alg"`
	Crv    string  `json:"crv"`
	N      string  `json:"n"`
	E      string  `json:"e"`
	X      string  `json:"x"`
	Y      string  `json:"y"`
	Issuer *string `json:"issuer"`

	public crypto.PublicKey
}

// readJWKs gives the keys for signatures of this issuer; one that cannot be
// read is left out.
func readJWKs(issuer string) func(entries []json.RawMessage) (map[string]*jwk, error) {
	return func(entries []json.RawMessage) (map[string]*jwk, error) {
		all := make(map[string]*jwk, len(entries))
		for _, entry := range entries {
			key := &jwk{}
			if json.Unmarshal(entry, key) != nil || key.Kid == "" || (key.Use != "" && key.Use != "sig") || !key.isFor(issuer) {
				continue
			}
			public, err := key.read()
			if err != nil {
				continue
			}
			key.public = public
			all[key.Kid] = key
		}
		return all, nil
	}
}

// isFor tells whether a key that says whose it is belongs to this issuer.
// {tenantid} stands for any tenant of Microsoft Entra.
func (k *jwk) isFor(issuer string) bool {
	if k.Issuer == nil || *k.Issuer == issuer {
		return true
	}
	before, after, open := strings.Cut(*k.Issuer, anyTenant)
	rest, starts := strings.CutPrefix(issuer, before)
	id, ends := strings.CutSuffix(rest, after)
	return open && starts && ends && tenant.MatchString(id)
}

func (k *jwk) read() (crypto.PublicKey, error) {
	switch {
	case k.Kty == "RSA":
		return k.readRSA()
	case k.Kty == "EC":
		return k.readEC()
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("not an Ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, errors.New("a kind of key this does not know")
}

func (k *jwk) readRSA() (crypto.PublicKey, error) {
	n, errN := base64.RawURLEncoding.DecodeString(k.N)
	e, errE := base64.RawURLEncoding.DecodeString(k.E)
	exponent := new(big.Int).SetBytes(e)
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
	if errN != nil || errE != nil || key.N.BitLen() < minRSABits || !exponent.IsInt64() || exponent.Int64() < 3 || exponent.BitLen() > 31 {
		return nil, errors.New("not an RSA key of 2048 bits or more")
	}
	key.E = int(exponent.Int64())
	return key, nil
}

func (k *jwk) readEC() (crypto.PublicKey, error) {
	curve, known := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[k.Crv]
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if !known || errX != nil || errY != nil {
		return nil, errors.New("not an elliptic curve key")
	}
	return ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
}
