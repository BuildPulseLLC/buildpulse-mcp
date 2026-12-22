package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BuildPulseLLC/buildpulse-mcp/internal/mcpserver"
)

func hashedForTest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// fakeSurfaces is a resolver over an in-memory session table.
func fakeSurfaces(t *testing.T, store Store, rows map[string]sessionSurfaceRow, fail map[string]bool) (*surfaceResolver, *atomic.Int64) {
	t.Helper()
	var lookups atomic.Int64
	r := newSurfaceResolver(store)
	r.lookup = func(_ context.Context, hashed string) (sessionSurfaceRow, error) {
		lookups.Add(1)
		for token, row := range rows {
			if hashedForTest(token) == hashed {
				return row, nil
			}
		}
		for token := range fail {
			if hashedForTest(token) == hashed {
				return sessionSurfaceRow{}, errors.New("documentdb unavailable")
			}
		}
		return sessionSurfaceRow{}, errSessionNotFound
	}
	return r, &lookups
}

const (
	chatgptToken = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"
	claudeToken  = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
	legacyChat   = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"
	legacyClaude = "f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3"
	brokenToken  = "a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4"
	unknownToken = "b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5"
	apiTokenBP   = "bp_6666666666666666666666666666666666666666666666666666666666666666"
)

func surfaceFixture(t *testing.T) (*surfaceResolver, *atomic.Int64) {
	t.Helper()
	store := newMemoryStore()
	ctx := context.Background()
	if err := store.PutClient(ctx, &registeredClient{ClientID: "mcp_chatgpt", ClientName: "ChatGPT",
		RedirectURIs: []string{"https://chatgpt.com/connector/oauth/abc"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutClient(ctx, &registeredClient{ClientID: "mcp_claude", ClientName: "Claude",
		RedirectURIs: []string{"https://claude.ai/api/mcp/auth_callback"}}); err != nil {
		t.Fatal(err)
	}
	return fakeSurfaces(t, store, map[string]sessionSurfaceRow{
		chatgptToken: {Surface: surfaceChatGPT, ClientID: "mcp_chatgpt"},
		claudeToken:  {Surface: surfaceGeneral, ClientID: "mcp_claude"},
		// Written before sessions carried a surface: the client decides.
		legacyChat:   {ClientID: "mcp_chatgpt"},
		legacyClaude: {ClientID: "mcp_claude"},
	}, map[string]bool{brokenToken: true})
}

func TestSurfaceFor(t *testing.T) {
	r, lookups := surfaceFixture(t)
	ctx := context.Background()
	cases := map[string]string{
		chatgptToken: surfaceChatGPT,
		claudeToken:  surfaceGeneral,
		legacyChat:   surfaceChatGPT,
		legacyClaude: surfaceGeneral,
		unknownToken: surfaceGeneral,
		apiTokenBP:   surfaceGeneral,
		brokenToken:  surfaceChatGPT, // the reviewed subset while the session cannot be read
		"":           surfaceGeneral,
	}
	for token, want := range cases {
		if got := r.surfaceFor(ctx, token); got != want {
			t.Errorf("surfaceFor(%q) = %s, want %s", token, got, want)
		}
	}
	before := lookups.Load()
	r.surfaceFor(ctx, chatgptToken)
	r.surfaceFor(ctx, apiTokenBP)
	if lookups.Load() != before {
		t.Error("a cached token or a bp_ token was looked up")
	}
	r.surfaceFor(ctx, brokenToken)
	if lookups.Load() != before+1 {
		t.Error("a failed lookup was cached")
	}
	// Expired entries are looked up again.
	r.mu.Lock()
	for k, e := range r.cache {
		e.expires = time.Now().Add(-time.Second)
		r.cache[k] = e
	}
	r.mu.Unlock()
	r.surfaceFor(ctx, chatgptToken)
	if lookups.Load() != before+2 {
		t.Error("an expired cache entry was not looked up again")
	}
	var nilResolver *surfaceResolver
	if nilResolver.surfaceFor(ctx, chatgptToken) != surfaceGeneral {
		t.Error("a nil resolver must serve the general surface")
	}
}

// The wired /mcp route serves a ChatGPT session exactly the pinned surface,
// with every operator switch on; other sessions are unchanged.
func TestWiredChatGPTSessionGetsPinnedSurface(t *testing.T) {
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/sandboxes/quote" {
			_, _ = w.Write([]byte(`{"size":"x64-2x","costPerMinuteUsd":0.0026}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer platform.Close()
	surfaces, _ := surfaceFixture(t)
	allOn := mcpserver.Options{JobExecTool: true, Ubuntu26FixTool: true, SandboxToolsForOAuthSessions: true}
	h := newHandler(serverDeps{platformURL: platform.URL, hostname: "test-task",
		oauth: newOAuthServer(newMemoryStore(), plaintextCrypter{}), tools: allOn, surfaces: surfaces})
	without := newHandler(serverDeps{platformURL: platform.URL, hostname: "test-task",
		oauth: newOAuthServer(newMemoryStore(), plaintextCrypter{}), tools: allOn})

	var pinned []string
	for _, tl := range mcpserver.PinnedChatGPTSurface().Tools {
		pinned = append(pinned, tl.Name)
	}
	sort.Strings(pinned)
	names := func(m map[string]bool) []string {
		var out []string
		for n := range m {
			out = append(out, n)
		}
		sort.Strings(out)
		return out
	}
	for _, token := range []string{chatgptToken, legacyChat, brokenToken} {
		if got := names(listedTools(t, h, token)); !reflect.DeepEqual(got, pinned) {
			t.Errorf("ChatGPT session %s… listed %v, want exactly %v", token[:6], got, pinned)
		}
	}
	// Claude, an unknown session and a bp_ token: the same list as with no
	// surface resolver at all.
	for _, token := range []string{claudeToken, legacyClaude, unknownToken, apiTokenBP} {
		got, want := names(listedTools(t, h, token)), names(listedTools(t, without, token))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("session %s… listed %v, want the unchanged %v", token[:6], got, want)
		}
	}
	if general := listedTools(t, h, claudeToken); !general["run_in_job"] || !general["check_ubuntu_26_readiness"] || !general["create_sandbox"] {
		t.Errorf("the general OAuth session lost a switched-on tool: %v", names(general))
	}
}

// A refresh token minted before sessions carried a surface: a ChatGPT
// client's lineage is recorded as chatgpt from then on (so it is served the
// pinned surface), and still holds no sandbox grant.
func TestRefreshBackfillsChatGPTSurface(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true, ChatGPT: true})
	ctx := context.Background()
	if err := h.mem.PutClient(ctx, &registeredClient{ClientID: "mcp_test", ClientName: "ChatGPT",
		RedirectURIs: []string{"https://chatgpt.com/connector/oauth/abc"}}); err != nil {
		t.Fatal(err)
	}
	h.seedGrantedRefresh(t, "old", "", orgAcme)
	scope, next := refreshOnce(t, h, "old")
	if scope != "buildpulse.read" {
		t.Errorf("a refresh token with no surface gained a grant: %q", scope)
	}
	if got := h.lastSession(t).Surface; got != surfaceChatGPT {
		t.Errorf("session surface = %q, want chatgpt", got)
	}
	rt, err := h.mem.PopRefresh(ctx, hashTokenB64(next))
	if err != nil || rt.Surface != surfaceChatGPT {
		t.Errorf("rotated refresh token surface = %+v, %v", rt, err)
	}

	// Any other client's lineage stays as it was.
	if err := h.mem.PutClient(ctx, &registeredClient{ClientID: "mcp_test", ClientName: "Claude",
		RedirectURIs: []string{"https://claude.ai/api/mcp/auth_callback"}}); err != nil {
		t.Fatal(err)
	}
	h.seedGrantedRefresh(t, "old2", "", orgAcme)
	refreshOnce(t, h, "old2")
	if got := h.lastSession(t).Surface; got != "" {
		t.Errorf("a general client's legacy session surface = %q, want unchanged", got)
	}
}

func TestSurfaceOfClient(t *testing.T) {
	ctx := context.Background()
	store := newMemoryStore()
	if err := store.PutClient(ctx, &registeredClient{ClientID: "mcp_chatgpt", ClientName: "ChatGPT",
		RedirectURIs: []string{"https://chatgpt.com/connector/oauth/abc"}}); err != nil {
		t.Fatal(err)
	}
	if got, err := surfaceOfClient(ctx, store, "mcp_chatgpt"); err != nil || got != surfaceChatGPT {
		t.Errorf("surfaceOfClient(chatgpt) = %s, %v", got, err)
	}
	if got, err := surfaceOfClient(ctx, store, "mcp_missing"); err != nil || got != surfaceGeneral {
		t.Errorf("surfaceOfClient(missing) = %s, %v", got, err)
	}
	if got, err := surfaceOfClient(ctx, store, ""); err != nil || got != surfaceGeneral {
		t.Errorf("surfaceOfClient(\"\") = %s, %v", got, err)
	}
}
