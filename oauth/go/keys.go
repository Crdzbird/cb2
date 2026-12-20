package cb2oauth

import (
	"context"
	"encoding/json"
	"errors"

	cb2 "github.com/Crdzbird/cb2/bindings/go"
)

type opener func(token string, rules cb2.Rules, implicit []byte) (map[string]any, error)

// Keys are the keys of access tokens. The caller keeps them open for as long
// as this is used.
type Keys struct {
	find func(ctx context.Context, id string) (opener, bool, error)
	make func(claims map[string]any, implicit []byte) (string, error)
}

var errKeyID = errors.New("cb2oauth: every key needs an id of its own")

type identified interface {
	KeyID() (string, bool)
}

func byID[K identified](keys []K, open func(K) (opener, error)) (func(context.Context, string) (opener, bool, error), error) {
	all := make(map[string]opener, len(keys))
	for _, key := range keys {
		id, named := key.KeyID()
		if _, taken := all[id]; taken || !named {
			return nil, errKeyID
		}
		opens, err := open(key)
		if err != nil {
			return nil, err
		}
		all[id] = opens
	}
	return func(_ context.Context, id string) (opener, bool, error) {
		opens, found := all[id]
		return opens, found, nil
	}, nil
}

// SharedKeys are for cb2.local tokens. current issues, others are still accepted.
func SharedKeys(current *cb2.LocalKey, others ...*cb2.LocalKey) (*Keys, error) {
	find, err := byID(append([]*cb2.LocalKey{current}, others...), func(key *cb2.LocalKey) (opener, error) {
		return func(token string, rules cb2.Rules, implicit []byte) (map[string]any, error) {
			return cb2.TokenOpen(key, token, rules, implicit)
		}, nil
	})
	return &Keys{find: find, make: func(claims map[string]any, implicit []byte) (string, error) {
		return cb2.TokenSeal(current, claims, implicit)
	}}, err
}

// SigningKeys are for cb2.public tokens. current issues, others are still accepted.
func SigningKeys(current *cb2.SecretKey, others ...*cb2.SecretKey) (*Keys, error) {
	find, err := byID(append([]*cb2.SecretKey{current}, others...), func(key *cb2.SecretKey) (opener, error) {
		half, err := key.PublicKey()
		if err != nil {
			return nil, err
		}
		id, _ := key.KeyID()
		return verifier(half, id)
	})
	return &Keys{find: find, make: func(claims map[string]any, implicit []byte) (string, error) {
		return cb2.TokenSign(current, claims, implicit)
	}}, err
}

// CheckingKeys are for a service that only checks cb2.public tokens.
func CheckingKeys(keys ...*cb2.PublicKey) (*Keys, error) {
	find, err := byID(keys, func(key *cb2.PublicKey) (opener, error) {
		id, _ := key.KeyID()
		return verifier(key, id)
	})
	return &Keys{find: find}, err
}

// KeysAt are the public keys behind the address of a KeyList. It is fetched
// when needed, and again for a key it does not have. The address is https,
// or http on this computer.
func KeysAt(address string) (*Keys, error) {
	remote, err := newRemoteKeys(address, readKeyList)
	if err != nil {
		return nil, err
	}
	return &Keys{find: remote.find}, nil
}

type listedKey struct {
	Kid string `json:"kid"`
	Key string `json:"key"`
}

// KeyList is the document with your public keys, for services that check
// cb2.public tokens. Serve it as application/json.
func KeyList(keys ...*cb2.SecretKey) ([]byte, error) {
	list := make([]listedKey, 0, len(keys))
	for _, key := range keys {
		id, named := key.KeyID()
		if !named {
			return nil, errKeyID
		}
		half, err := key.PublicKey()
		if err != nil {
			return nil, err
		}
		text, err := half.ToPaserk()
		half.Close()
		if err != nil {
			return nil, err
		}
		list = append(list, listedKey{Kid: id, Key: text})
	}
	return json.Marshal(map[string]any{"keys": list})
}

func readKeyList(entries []json.RawMessage) (map[string]opener, error) {
	all := make(map[string]opener, len(entries))
	for _, entry := range entries {
		var listed listedKey
		if err := json.Unmarshal(entry, &listed); err != nil {
			return nil, err
		}
		key, err := cb2.PublicKeyFromPaserk(listed.Key)
		if err != nil {
			return nil, err
		}
		if all[listed.Kid], err = verifier(key, listed.Kid); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// verifier gives the key the id it is known under, since a token is checked
// against the id of its key.
func verifier(key *cb2.PublicKey, id string) (opener, error) {
	if err := key.SetKeyID(id); err != nil {
		return nil, err
	}
	return func(token string, rules cb2.Rules, implicit []byte) (map[string]any, error) {
		return cb2.TokenVerify(key, token, rules, implicit)
	}, nil
}
