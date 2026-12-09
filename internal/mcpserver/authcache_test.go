package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// statusPlatform answers every request with the status it is currently set to.
func statusPlatform(t *testing.T, status *atomic.Int64) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(`{"organizations":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// A token the Platform API keeps refusing stops being sent upstream: after
// the threshold every call is answered locally with the same message.
func TestRefusedTokenIsAnsweredLocally(t *testing.T) {
	var status atomic.Int64
	status.Store(http.StatusUnauthorized)
	platform, hits := statusPlatform(t, &status)
	c := NewClient(platform.URL, "0000000000000000000000000000000000000bad")

	var last error
	for i := 0; i < rejectedTokenThreshold+20; i++ {
		_, _, last = c.Get(context.Background(), "/api/me/organizations", nil)
		if last == nil {
			t.Fatal("a refused token got an answer")
		}
	}
	if got := hits.Load(); got != rejectedTokenThreshold {
		t.Fatalf("%d upstream calls for a refused token, want %d", got, rejectedTokenThreshold)
	}
	if !strings.Contains(last.Error(), "authentication failed (401)") {
		t.Errorf("the local answer reads differently from a live 401: %v", last)
	}
	// The sandbox transport shares the cache.
	st, err := c.sandboxCall(context.Background(), http.MethodGet, "/api/v1/sandboxes", nil, nil, nil)
	if st != http.StatusUnauthorized || err == nil || hits.Load() != rejectedTokenThreshold {
		t.Errorf("sandboxCall: status %d err %v after %d upstream calls", st, err, hits.Load())
	}
	// Another token is not affected, and another client with the same token is.
	other := NewClient(platform.URL, "0000000000000000000000000000000000000ba2")
	if other.authRejected() {
		t.Error("one token's refusals blocked another")
	}
	if !NewClient(platform.URL, "0000000000000000000000000000000000000bad").authRejected() {
		t.Error("the cache is per client, not per credential")
	}
}

// One refusal is not enough (a credential that is still being written can be
// refused once), a success clears the count, and a block ends by itself.
func TestRefusedTokenCacheForgives(t *testing.T) {
	rc := &rejectionCache{m: map[string]*rejection{}}
	now := time.Unix(1796817600, 0)
	for i := 0; i < rejectedTokenThreshold-1; i++ {
		rc.note("k", http.StatusUnauthorized, now)
	}
	if rc.blocked("k", now) {
		t.Fatal("blocked below the threshold")
	}
	rc.note("k", http.StatusOK, now)
	rc.note("k", http.StatusUnauthorized, now)
	if rc.blocked("k", now) {
		t.Fatal("a success did not clear the count")
	}
	for i := 0; i < rejectedTokenThreshold; i++ {
		rc.note("k", http.StatusUnauthorized, now)
	}
	if !rc.blocked("k", now) {
		t.Fatal("not blocked at the threshold")
	}
	// A timeout or a 5xx says nothing about the credential.
	rc.note("k", 0, now)
	rc.note("k", http.StatusBadGateway, now)
	if !rc.blocked("k", now) {
		t.Fatal("an upstream failure cleared a refused token")
	}
	if rc.blocked("k", now.Add(rejectedTokenTTL+time.Second)) {
		t.Fatal("the block did not end")
	}
	// Asked again after the block and refused again: blocked again at once.
	rc.note("k", http.StatusUnauthorized, now.Add(rejectedTokenTTL+time.Second))
	if !rc.blocked("k", now.Add(rejectedTokenTTL+2*time.Second)) {
		t.Fatal("a token refused again after its block was let through")
	}
	// 403 and 404 come after the credential was accepted.
	rc.note("k", http.StatusForbidden, now)
	if rc.blocked("k", now) {
		t.Fatal("a 403 did not clear the count")
	}
}

func TestRefusedTokenCacheIsBounded(t *testing.T) {
	rc := &rejectionCache{m: map[string]*rejection{}}
	now := time.Unix(1796817600, 0)
	for i := 0; i < rejectedTokenMaxEntries+50; i++ {
		rc.note(strings.Repeat("k", 1)+time.Duration(i).String(), http.StatusUnauthorized, now)
	}
	if n := len(rc.m); n > rejectedTokenMaxEntries {
		t.Fatalf("%d entries, bound is %d", n, rejectedTokenMaxEntries)
	}
}

type countingGate struct {
	limit            int
	asked, refusals  int
	allowedLastCheck bool
}

func (g *countingGate) Allow() bool {
	g.asked++
	g.allowedLastCheck = g.refusals < g.limit
	return g.allowedLastCheck
}
func (g *countingGate) Refused() { g.refusals++ }

// Each new made-up bp_ token costs one probe only until its caller has had
// its share of refusals; after that it is answered "no sandboxes" with no
// upstream call. A bp_ string that is not shaped like a token never costs one.
func TestSandboxProbeIsBoundedPerCaller(t *testing.T) {
	platform, probes := probeServer(t, http.StatusUnauthorized, ``)
	gate := &countingGate{limit: 3}
	opts := Options{SandboxProbeGate: gate}
	for i := 0; i < 10; i++ {
		token := "bp_" + strings.Repeat("0", 62) + string(rune('a'+i%6)) + string(rune('0'+i))
		if NewClient(platform.URL, token).SandboxesVisible(context.Background(), opts) {
			t.Fatal("a refused token was offered sandboxes")
		}
	}
	if got := probes.Load(); got != 3 {
		t.Fatalf("%d probes for 10 made-up tokens with a budget of 3", got)
	}
	if gate.refusals != 3 {
		t.Errorf("%d refusals recorded", gate.refusals)
	}

	before := probes.Load()
	for _, malformed := range []string{"bp_short", "bp_" + strings.Repeat("Z", 64), "bp_" + strings.Repeat("a", 65), "bp_"} {
		if NewClient(platform.URL, malformed).SandboxesVisible(context.Background(), Options{}) {
			t.Fatalf("%q was offered sandboxes", malformed)
		}
	}
	if probes.Load() != before {
		t.Errorf("a malformed bp_ string was sent upstream (%d probes)", probes.Load()-before)
	}
}

// A token that has been seen working is always asked about again, whatever
// its caller's budget, and a refusal that is not a 401 does not use budget.
func TestSandboxProbeGateSparesWorkingTokens(t *testing.T) {
	good, probes := probeServer(t, http.StatusOK, quoteOK)
	token := "bp_" + strings.Repeat("c", 64)
	closed := &countingGate{limit: 0}
	if NewClient(good.URL, token).SandboxesVisible(context.Background(), Options{SandboxProbeGate: closed}) {
		t.Fatal("a closed gate let a new token through")
	}
	if probes.Load() != 0 {
		t.Fatal("a closed gate still probed")
	}
	if !NewClient(good.URL, token).SandboxesVisible(context.Background(), Options{}) {
		t.Fatal("not visible")
	}
	// Expire the answer; the gate is still closed.
	sum := tokenVisibilityKey(token)
	sandboxVisibilityPut(sum, visibility{ok: true, expires: time.Now().Add(-time.Second)}, time.Now())
	if !NewClient(good.URL, token).SandboxesVisible(context.Background(), Options{SandboxProbeGate: closed}) {
		t.Fatal("a token seen working was not asked about again behind a closed gate")
	}

	notEntitled, _ := probeServer(t, http.StatusNotFound, `{"error":"not found"}`)
	open := &countingGate{limit: 5}
	NewClient(notEntitled.URL, "bp_"+strings.Repeat("d", 64)).SandboxesVisible(context.Background(), Options{SandboxProbeGate: open})
	if open.refusals != 0 {
		t.Error("a valid token without sandboxes used its caller's refusal budget")
	}
}

func tokenVisibilityKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
