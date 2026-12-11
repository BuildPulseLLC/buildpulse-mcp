package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BuildPulseLLC/buildpulse-mcp/internal/mcpserver"
)

func TestSandboxToolOptionsFromEnv(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want mcpserver.Options
	}{
		{nil, mcpserver.Options{}},
		{map[string]string{"MCP_SANDBOX_TOOLS": "off"}, mcpserver.Options{SandboxToolsOff: true}},
		{map[string]string{"MCP_SANDBOX_TOOLS": " OFF "}, mcpserver.Options{SandboxToolsOff: true}},
		// Only "off" turns them off: a typo must not read as a switch.
		{map[string]string{"MCP_SANDBOX_TOOLS": "false"}, mcpserver.Options{}},
		{map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": "true"}, mcpserver.Options{SandboxToolsForOAuthSessions: true}},
		// Only "true" opens OAuth sessions.
		{map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": "1"}, mcpserver.Options{}},
		{map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": "on"}, mcpserver.Options{}},
	}
	for _, tc := range cases {
		got := sandboxToolOptions(func(k string) string { return tc.env[k] })
		if got != tc.want {
			t.Errorf("%v: got %+v, want %+v", tc.env, got, tc.want)
		}
	}
}

// listedTools asks the wired /mcp route for its tool list as token.
func listedTools(t *testing.T, h http.Handler, token string) map[string]bool {
	t.Helper()
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("tools/list: status %d: %s", w.Code, w.Body.String())
	}
	raw, _ := io.ReadAll(w.Body)
	payload := string(raw)
	// The answer may be one SSE event; the JSON is its data line.
	if i := strings.Index(payload, "data: "); i >= 0 {
		payload = payload[i+len("data: "):]
		if j := strings.Index(payload, "\n"); j >= 0 {
			payload = payload[:j]
		}
	}
	var msg struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(payload), &msg); err != nil {
		t.Fatalf("tools/list answer: %v: %q", err, raw)
	}
	out := map[string]bool{}
	for _, tl := range msg.Result.Tools {
		out[tl.Name] = true
	}
	if len(out) == 0 {
		t.Fatalf("no tools listed: %q", raw)
	}
	return out
}

// The hosted route table offers the sandbox tools to a bp_ token whose
// organization has sandboxes, and to nobody else: not an organization
// platform-api refuses, not an OAuth session, and nobody once the switch is
// off. An OAuth session is never even asked about.
func TestWiredSandboxToolGate(t *testing.T) {
	const allowed = "bp_1111111111111111111111111111111111111111111111111111111111111111"
	const other = "bp_2222222222222222222222222222222222222222222222222222222222222222"
	const oauthSession = "3333333333333333333333333333333333333333"
	var oauthProbes atomic.Int64
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/sandboxes/quote" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer " + allowed:
			_, _ = w.Write([]byte(`{"size":"x64-2x","costPerMinuteUsd":0.0026}`))
		case "Bearer " + oauthSession:
			oauthProbes.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer platform.Close()

	handler := func(opts mcpserver.Options) http.Handler {
		return newHandler(serverDeps{platformURL: platform.URL, hostname: "test-task",
			oauth: newOAuthServer(newMemoryStore(), plaintextCrypter{}), tools: opts})
	}
	sandboxTools := []string{"create_sandbox", "run_command", "list_sandbox_regions", "create_snapshot", "delete_snapshot",
		"create_preview_url", "revoke_preview_url"}
	has := func(tools map[string]bool) bool {
		n := 0
		for _, name := range sandboxTools {
			if tools[name] {
				n++
			}
		}
		if n != 0 && n != len(sandboxTools) {
			t.Fatalf("a partial sandbox tool list: %v", tools)
		}
		return n > 0
	}

	h := handler(mcpserver.Options{})
	withSandboxes := listedTools(t, h, allowed)
	if !has(withSandboxes) {
		t.Error("an organization with sandboxes is not offered the tools")
	}
	without := listedTools(t, h, other)
	if has(without) {
		t.Error("an organization without sandboxes is offered the tools")
	}
	oauth := listedTools(t, h, oauthSession)
	if has(oauth) || len(oauth) != len(without) {
		t.Errorf("an OAuth session's tool list changed: %d tools, want %d", len(oauth), len(without))
	}
	if oauthProbes.Load() != 0 {
		t.Error("an OAuth session was asked about")
	}
	if !without["get_runner_status"] || !oauth["find_flaky_tests"] {
		t.Error("the read-only tools are missing")
	}

	if has(listedTools(t, handler(mcpserver.Options{SandboxToolsOff: true}), allowed)) {
		t.Error("MCP_SANDBOX_TOOLS=off still offers the tools")
	}
}
