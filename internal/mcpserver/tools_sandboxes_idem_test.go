package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func createReq(rpcID, session string) *mcp.CallToolRequest {
	h := http.Header{}
	if rpcID != "" {
		h.Set(RequestIDHeader, rpcID)
	}
	if session != "" {
		h.Set("Mcp-Session-Id", session)
	}
	return &mcp.CallToolRequest{Extra: &mcp.RequestExtra{Header: h}}
}

// A repeat of the same call derives the same key; anything that makes it a
// different call derives another.
func TestCreateSandboxKeyIsStableForTheSameCall(t *testing.T) {
	now := time.Unix(1796817600, 0) // on a window boundary
	a := NewClient("https://platform.example.test", "bp_"+strings.Repeat("a", 64))
	b := NewClient("https://platform.example.test", "bp_"+strings.Repeat("b", 64))
	body := map[string]any{"timeoutSeconds": 3600, "maxCostUsd": 0.25, "name": "x"}
	same := map[string]any{"name": "x", "maxCostUsd": 0.25, "timeoutSeconds": 3600}
	other := map[string]any{"timeoutSeconds": 3600, "maxCostUsd": 0.25, "name": "y"}

	key := createSandboxKey(a, createReq("7", "s1"), body, now)
	if key == "" || len(key) > 255 {
		t.Fatalf("key %q", key)
	}
	if strings.Contains(key, strings.Repeat("a", 64)) {
		t.Fatal("the key carries the credential")
	}
	if got := createSandboxKey(a, createReq("7", "s1"), same, now.Add(9*time.Minute)); got != key {
		t.Error("the same call, sent again inside the window, got another key")
	}
	for what, got := range map[string]string{
		"another request id": createSandboxKey(a, createReq("8", "s1"), body, now),
		"other arguments":    createSandboxKey(a, createReq("7", "s1"), other, now),
		"another credential": createSandboxKey(b, createReq("7", "s1"), body, now),
		"another session":    createSandboxKey(a, createReq("7", "s2"), body, now),
		"a later window":     createSandboxKey(a, createReq("7", "s1"), body, now.Add(createKeyWindow)),
	} {
		if got == key || got == "" {
			t.Errorf("%s derived the same key (%q)", what, got)
		}
	}
	// No request id, or no session id: no derived key, so the transport falls
	// back to a random one. Two clients that share a token and send no session
	// id must never be handed the same key.
	for _, req := range []*mcp.CallToolRequest{nil, {}, createReq("", "s1"), createReq("7", "")} {
		if got := createSandboxKey(a, req, body, now); got != "" {
			t.Errorf("a call with no request id or no session id derived %q", got)
		}
	}
}

// End to end at the API: the same call twice sends one key, and a call with
// no request id still sends a key of its own each time.
func TestCreateSandboxSendsTheDerivedKey(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 201, `{"id":"` + testSbxID + `","state":"ready"}`
	})
	c := NewClient(platform.URL, sbxToken(t))
	h := createSandbox(c)
	in := createSandboxInput{Name: "x"}
	for i := 0; i < 2; i++ {
		if _, _, err := h(context.Background(), createReq("41", "session-a"), in); err != nil {
			t.Fatal(err)
		}
	}
	// The same request id and arguments with no session id, twice (two
	// clients sharing the token would look like this), then with none of it.
	for _, req := range []*mcp.CallToolRequest{createReq("41", ""), createReq("41", ""), {}, {}} {
		if _, _, err := h(context.Background(), req, in); err != nil {
			t.Fatal(err)
		}
	}
	got := calls()
	if len(got) != 6 {
		t.Fatalf("%d calls", len(got))
	}
	if got[0].idem == "" || got[0].idem != got[1].idem {
		t.Errorf("the same call sent two keys: %q, %q", got[0].idem, got[1].idem)
	}
	seen := map[string]bool{got[0].idem: true}
	for i, c := range got[2:] {
		if c.idem == "" || seen[c.idem] {
			t.Errorf("call %d with no session id or no request id repeated a key: %q", i+2, c.idem)
		}
		seen[c.idem] = true
	}
}

// A repeat that arrives while the first send is still running waits for the
// first one's answer and returns the same sandbox.
func TestCreateSandboxRepeatWaitsForTheFirstSend(t *testing.T) {
	saved := createInProgressRetry
	createInProgressRetry = 5 * time.Millisecond
	t.Cleanup(func() { createInProgressRetry = saved })
	var n atomic.Int64
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"a create with this Idempotency-Key is still in progress","reason":"idempotency_in_progress"}`))
			return
		}
		w.Header().Set("Idempotent-Replayed", "true")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"` + testSbxID + `","state":"ready"}`))
	}))
	defer platform.Close()
	var p platformSandbox
	ctx := withIdempotencyKey(context.Background(), "mcp-test")
	if err := createSandboxOnce(ctx, NewClient(platform.URL, sbxToken(t)), map[string]any{}, &p); err != nil {
		t.Fatal(err)
	}
	if p.ID != testSbxID || n.Load() != 2 {
		t.Fatalf("id %q after %d sends", p.ID, n.Load())
	}
	// A cancelled caller is not kept waiting.
	n.Store(0)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := createSandboxOnce(cctx, NewClient(platform.URL, sbxToken(t)+""), map[string]any{}, &p); err == nil {
		t.Error("a cancelled repeat reported success")
	}
}
