package mcpserver

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Negative caching for credentials the Platform API refuses.
//
// The hosted server accepts any Authorization-shaped string and lets the
// Platform API decide whether it is a credential. That keeps the two from
// drifting, but it also means a caller with a made-up token can turn every
// request into an upstream call and a database lookup. Three things bound
// that:
//
//   - a token the Platform API has answered 401 for several times in a row is
//     answered locally for a short while (rejectedTokens);
//   - a bp_ token that does not have the shape of one is never asked about
//     (apiTokenShaped);
//   - a caller may only cause so many refused probes (ProbeGate).
//
// Nothing here turns a request away at the transport: a session with a token
// nobody recognises is still listed the read-only tools, and each tool call
// answers "authentication failed", exactly as before.

const (
	// A token is answered locally once it has been refused this many times
	// with no success in between. More than one, so a brand-new credential
	// that is refused once while it is still being written is not locked out.
	rejectedTokenThreshold = 3
	// rejectedTokenTTL is how long a refused token is answered locally before
	// it is asked about again (one upstream call per token per TTL).
	rejectedTokenTTL = time.Minute
	// rejectedTokenMaxEntries bounds the cache.
	rejectedTokenMaxEntries = 10000
)

// errTokenRejected is what a call gets for a token in the negative cache.
// The text is the same one a live 401 produces.
var errTokenRejected = errors.New("authentication failed (401): the token is missing, invalid or expired")

type rejection struct {
	count   int
	blocked time.Time // answered locally until then
	seen    time.Time
}

type rejectionCache struct {
	mu sync.Mutex
	m  map[string]*rejection
}

var rejectedTokens = &rejectionCache{m: map[string]*rejection{}}

// rejectionKey is the cache key for a credential at one Platform API: a
// digest, never the credential.
func (c *Client) rejectionKey() string {
	sum := sha256.Sum256([]byte(c.baseURL + "\x00" + c.token))
	return hex.EncodeToString(sum[:])
}

// blocked reports whether key is being answered locally right now.
func (rc *rejectionCache) blocked(key string, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	r, ok := rc.m[key]
	return ok && r.count >= rejectedTokenThreshold && now.Before(r.blocked)
}

// note records the Platform API's answer for key: a 401 counts toward the
// threshold, and any answer that shows the credential was accepted clears it.
// Other failures (a timeout, a 5xx) say nothing about the credential.
func (rc *rejectionCache) note(key string, status int, now time.Time) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if status != http.StatusUnauthorized {
		if status > 0 && status < 500 {
			delete(rc.m, key)
		}
		return
	}
	r, ok := rc.m[key]
	if !ok {
		if len(rc.m) >= rejectedTokenMaxEntries {
			for k, old := range rc.m {
				if now.Sub(old.seen) > rejectedTokenTTL {
					delete(rc.m, k)
				}
			}
			if len(rc.m) >= rejectedTokenMaxEntries {
				rc.m = map[string]*rejection{}
			}
		}
		r = &rejection{}
		rc.m[key] = r
	}
	r.count++
	r.seen = now
	if r.count >= rejectedTokenThreshold {
		r.blocked = now.Add(rejectedTokenTTL)
	}
}

// authRejected reports whether this client's token is in the negative cache.
func (c *Client) authRejected() bool {
	if c == nil || c.token == "" {
		return false
	}
	return rejectedTokens.blocked(c.rejectionKey(), time.Now())
}

// noteAuth records an upstream status for this client's token.
func (c *Client) noteAuth(status int) {
	if c == nil || c.token == "" {
		return
	}
	rejectedTokens.note(c.rejectionKey(), status, time.Now())
}

var apiTokenRe = regexp.MustCompile(`^bp_[0-9a-f]{64}$`)

// apiTokenShaped reports whether a token that starts with bp_ has the shape
// of an API token. The Platform API refuses every other bp_ string without
// looking it up, so there is nothing to ask it.
func apiTokenShaped(token string) bool {
	return !strings.HasPrefix(token, "bp_") || apiTokenRe.MatchString(token)
}

// ProbeGate bounds the upstream probes one caller can cause with credentials
// the Platform API does not recognise. The hosted server keys it by client
// address; the stdio server has one credential and no gate.
type ProbeGate interface {
	// Allow reports whether this caller may cause another probe for a
	// credential that has never been seen working.
	Allow() bool
	// Refused records that a probe this caller caused was answered 401.
	Refused()
}
