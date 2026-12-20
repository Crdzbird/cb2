package cb2oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	maxListBytes = 1_000_000
	cooldown     = 30 * time.Second
	fresh        = 10 * time.Minute
)

var listClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// remoteKeys is a key list behind an address: fetched when needed, and again
// for a key it does not have, at most every 30 seconds.
type remoteKeys[K any] struct {
	address string
	read    func(entries []json.RawMessage) (map[string]K, error)
	clock   func() time.Time

	mu      sync.Mutex
	known   map[string]K
	fetched time.Time
}

func newRemoteKeys[K any](address string, read func([]json.RawMessage) (map[string]K, error)) (*remoteKeys[K], error) {
	target, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	if target.Scheme != "https" && (target.Scheme != "http" || !isLocal(target.Hostname())) {
		return nil, fmt.Errorf("cb2oauth: the keys of an issuer have to come over https: %s", address)
	}
	return &remoteKeys[K]{address: address, read: read, clock: time.Now}, nil
}

func isLocal(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func (r *remoteKeys[K]) find(ctx context.Context, id string) (K, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key, found := r.known[id]
	age := r.clock().Sub(r.fetched)
	if age > fresh || (!found && age > cooldown) {
		known, err := r.fetch(ctx)
		if err != nil {
			return key, false, &Error{Code: "temporarily_unavailable", Reason: "keys", Err: err}
		}
		r.known, r.fetched = known, r.clock()
		key, found = known[id]
	}
	return key, found, nil
}

func (r *remoteKeys[K]) fetch(ctx context.Context) (map[string]K, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	answer, err := listClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the key list answered %d", answer.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(answer.Body, maxListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxListBytes {
		return nil, errors.New("the key list is too long")
	}
	return readList(body, r.read)
}

// readList reads the member keys of a JSON Web Key Set or a list of cb2 keys.
func readList[K any](document []byte, read func([]json.RawMessage) (map[string]K, error)) (map[string]K, error) {
	var list struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(document, &list); err != nil {
		return nil, err
	}
	if list.Keys == nil {
		return nil, errors.New("the key list has no keys")
	}
	return read(list.Keys)
}
