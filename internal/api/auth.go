// Package api is Tide's private read-only REST API, version 1, on the spark network.
package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
)

// scope is what a consumer may read.
type scope string

const (
	analyticsRead scope = "analytics:read"
	visitorDetail scope = "visitor:detail"
	statusRead    scope = "status:read"
)

// consumer is a caller with its own token in the environment variable Key.
type consumer struct {
	Name     string
	Key      string
	Scopes   []scope
	Optional bool
}

// consumers may use the API; each is off while its token is unset, so Tide starts without them.
var consumers = []consumer{
	{Name: "vista", Key: "SHARED_TIDE_VISTA_TOKEN", Scopes: []scope{analyticsRead, visitorDetail, statusRead}, Optional: true},
	{Name: "sonar", Key: "SHARED_TIDE_SONAR_TOKEN", Scopes: []scope{statusRead}, Optional: true},
}

const minTokenLength = 32

// credential is a consumer and its token's digest; the token itself isn't kept.
type credential struct {
	consumer consumer
	digest   [sha256.Size]byte
}

// loadCredentials refuses a short or shared token at start; an unset optional one turns its consumer off.
func loadCredentials(getenv func(string) string, list []consumer) ([]credential, error) {
	creds := make([]credential, 0, len(list))
	owners := map[[sha256.Size]byte]string{}
	for _, c := range list {
		token := strings.TrimSpace(getenv(c.Key))
		switch {
		case token == "" && c.Optional:
			continue
		case token == "":
			return nil, fmt.Errorf("api: %s's token, %s, isn't set: create it in Cove (generate %s 64)", c.Name, c.Key, c.Key)
		case len(token) < minTokenLength:
			return nil, fmt.Errorf("api: %s's token, %s, is %d characters; it needs at least %d: generate a new one in Cove (generate %s 64)", c.Name, c.Key, len(token), minTokenLength, c.Key)
		}
		d := sha256.Sum256([]byte(token))
		if other, ok := owners[d]; ok {
			return nil, fmt.Errorf("api: %s and %s have the same token: each consumer needs its own, so generate a new %s in Cove", other, c.Name, c.Key)
		}
		owners[d] = c.Name
		creds = append(creds, credential{consumer: c, digest: d})
	}
	return creds, nil
}

// identify finds the token's consumer, comparing every digest in constant time.
func identify(creds []credential, token string) (consumer, bool) {
	d := sha256.Sum256([]byte(token))
	var found consumer
	ok := false
	for _, c := range creds {
		if subtle.ConstantTimeCompare(d[:], c.digest[:]) == 1 {
			found, ok = c.consumer, true
		}
	}
	return found, ok
}

func (c consumer) may(s scope) bool {
	for _, have := range c.Scopes {
		if have == s {
			return true
		}
	}
	return false
}
