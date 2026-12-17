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

// The tool-list options follow the switches: the off switch hides the tools
// from everyone, and an OAuth session is asked about only when at least one
// OAuth surface is open.
func TestSandboxToolOptionsFromPolicy(t *testing.T) {
	cases := []struct {
		p    sandboxPolicy
		want mcpserver.Options
	}{
		{sandboxPolicy{}, mcpserver.Options{}},
		{sandboxPolicy{Off: true}, mcpserver.Options{SandboxToolsOff: true}},
		{sandboxPolicy{OAuth: true}, mcpserver.Options{SandboxToolsForOAuthSessions: true}},
		{sandboxPolicy{ChatGPT: true}, mcpserver.Options{SandboxToolsForOAuthSessions: true}},
		{sandboxPolicy{Off: true, OAuth: true, ChatGPT: true}, mcpserver.Options{SandboxToolsOff: true}},
	}
	for _, tc := range cases {
		if got := sandboxToolOptions(tc.p); got != tc.want {
			t.Errorf("%+v: got %+v, want %+v", tc.p, got, tc.want)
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
		"create_preview_url", "revoke_preview_url", "get_command_output", "kill_command", "list_processes", "restart_sandbox",
		"list_sandbox_sizes", "create_volume", "list_volumes", "get_volume", "delete_volume"}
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

// With an OAuth surface open, the wired route asks the Platform API about an
// OAuth session and lists the sandbox tools only for the session it accepts:
// the one whose user made the sandbox choice on the consent screen. A session
// without the grant (every ChatGPT session while its switch is off, and every
// session whose user kept the default) is refused there and keeps the
// read-only list.
func TestWiredSandboxToolGateForOAuthSessions(t *testing.T) {
	const granted = "4444444444444444444444444444444444444444"
	const readOnly = "5555555555555555555555555555555555555555"
	var probes atomic.Int64
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/sandboxes/quote" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		probes.Add(1)
		if r.Header.Get("Authorization") == "Bearer "+granted {
			_, _ = w.Write([]byte(`{"size":"x64-2x","costPerMinuteUsd":0.0028}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer platform.Close()
	handler := func(p sandboxPolicy) http.Handler {
		return newHandler(serverDeps{platformURL: platform.URL, hostname: "test-task",
			oauth: newOAuthServer(newMemoryStore(), plaintextCrypter{}), tools: sandboxToolOptions(p)})
	}

	open := handler(sandboxPolicy{OAuth: true})
	with := listedTools(t, open, granted)
	without := listedTools(t, open, readOnly)
	if !with["create_sandbox"] || !with["run_command"] || !with["delete_sandbox"] {
		t.Error("a session with the sandbox grant is not offered the tools")
	}
	if without["create_sandbox"] || len(without) >= len(with) {
		t.Errorf("a session without the grant is offered sandbox tools (%d vs %d tools)", len(without), len(with))
	}
	if !without["find_flaky_tests"] || !without["get_runner_status"] {
		t.Error("the read-only tools are missing")
	}

	// No OAuth surface open, or the off switch: no session is even asked about.
	before := probes.Load()
	for name, p := range map[string]sandboxPolicy{"no switch": {}, "off switch": {Off: true, OAuth: true, ChatGPT: true}} {
		if tools := listedTools(t, handler(p), granted); tools["create_sandbox"] || len(tools) != len(without) {
			t.Errorf("%s: an OAuth session got %d tools, want the read-only %d", name, len(tools), len(without))
		}
	}
	if probes.Load() != before {
		t.Error("an OAuth session was asked about while no OAuth surface was open")
	}
}
