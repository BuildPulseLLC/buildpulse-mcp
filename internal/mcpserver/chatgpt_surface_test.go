package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// reviewedChatGPTSurfaces holds, for every ChatGPT plugin version that was
// submitted to OpenAI, the sha256 of its surface (chatgptSurfaceDigest). The
// entry for the version in chatgpt_surface.json must match the file.
//
// Add a line here only together with a new version in chatgpt_surface.json,
// a rebuilt plugin package and a submission in the OpenAI portal
// (docs/chatgpt-plugin.md). Never edit an existing line.
var reviewedChatGPTSurfaces = map[string]string{
	// Submitted 2026-11-20, approved. The surface of commit 924cc08 (#84).
	"1.0.0": "6eabdb7f5f4a2d65b0a8249a071f16cb7a18ebfd08f8908e9d560210ccbbc365",
}

const chatGPTChangeHowTo = `
The ChatGPT surface is what OpenAI reviewed for the BuildPulse ChatGPT plugin.
ChatGPT sessions are served internal/mcpserver/chatgpt_surface.json, and OpenAI
re-scans the live server, so any change here goes back to OpenAI review.

If you did not mean to change what ChatGPT sees, revert your change to
chatgpt_surface.json (or to the code that serves it).

To change it on purpose (docs/chatgpt-plugin.md):
  1. edit chatgpt_surface.json and bump "version" (e.g. 1.0.0 -> 1.1.0);
  2. add the new version and the digest printed above to
     reviewedChatGPTSurfaces in chatgpt_surface_test.go;
  3. regenerate the plugin package with that version:
     scripts/chatgpt-package.sh <package dir> <out.zip>;
  4. deploy, then in the OpenAI portal: upload the package, Scan Tools,
     submit for review, and publish once approved.`

// chatgptSurfaceDigest is the sha256 of the surface's instructions and tools,
// over their canonical JSON (keys sorted), so whitespace in the file does
// not count and every word and schema keyword does.
func chatgptSurfaceDigest(t *testing.T, s ChatGPTSurface) string {
	t.Helper()
	b, err := json.Marshal(struct {
		Instructions string `json:"instructions"`
		Tools        any    `json:"tools"`
	}{s.Instructions, canonicalJSON(t, s.Tools)})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// canonicalJSON round-trips v through JSON into plain maps and slices, which
// json.Marshal writes with sorted keys.
func canonicalJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestChatGPTSurfaceIsPinned fails when chatgpt_surface.json changes without
// a new version, or a new version appears without its digest recorded.
func TestChatGPTSurfaceIsPinned(t *testing.T) {
	s := PinnedChatGPTSurface()
	got := chatgptSurfaceDigest(t, s)
	want, ok := reviewedChatGPTSurfaces[s.Version]
	if !ok {
		t.Fatalf("chatgpt_surface.json is version %q, which has no digest in reviewedChatGPTSurfaces.\nIts digest is %s.\n%s", s.Version, got, chatGPTChangeHowTo)
	}
	if got != want {
		t.Fatalf("chatgpt_surface.json changed but is still version %q.\nRecorded digest %s, the file now hashes to %s.\n%s", s.Version, want, got, chatGPTChangeHowTo)
	}
}

// chatGPTSession is an MCP client connected to a ChatGPT session with every
// operator switch on, so nothing the switches add can reach the list.
func chatGPTSession(t *testing.T) *mcp.ClientSession {
	t.Helper()
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(platform.Close)
	srv := NewWithOptions(NewClient(platform.URL, strings.Repeat("a", 40)), Options{
		ChatGPTSurface:               true,
		JobExecTool:                  true,
		Ubuntu26FixTool:              true,
		SandboxToolsForOAuthSessions: true,
	})
	clientT, serverT := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := srv.Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "chatgpt-test"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// TestChatGPTSessionIsServedThePinnedSurface: names, titles, descriptions,
// schemas, annotations and instructions, exactly as in the file.
func TestChatGPTSessionIsServedThePinnedSurface(t *testing.T) {
	s := PinnedChatGPTSurface()
	cs := chatGPTSession(t)
	if got := cs.InitializeResult().Instructions; got != s.Instructions {
		t.Errorf("ChatGPT session instructions differ from chatgpt_surface.json:\n got %q\nwant %q\n%s", got, s.Instructions, chatGPTChangeHowTo)
	}
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if got, want := canonicalJSON(t, res.Tools), canonicalJSON(t, s.Tools); !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		t.Errorf("ChatGPT session tool list differs from chatgpt_surface.json; served:\n%s\n%s", gotJSON, chatGPTChangeHowTo)
	}
}

// The reviewed 1.0.0 surface is these twelve tools. A later version may
// change the list; this test then changes with it.
func TestChatGPTSurfaceToolNames(t *testing.T) {
	if v := PinnedChatGPTSurface().Version; v != "1.0.0" {
		t.Skipf("surface is version %s; update this list for it", v)
	}
	want := []string{
		"find_flaky_tests", "get_recent_failures", "get_repo_coverage", "get_repo_flakiness",
		"get_runner_configs", "get_runner_status", "get_runner_usage", "get_submission_test_results",
		"get_test_history", "list_my_organizations", "list_recent_submissions", "list_repositories",
	}
	res, err := chatGPTSession(t).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var got []string
	for _, tool := range res.Tools {
		got = append(got, tool.Name)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ChatGPT tools = %v, want %v", got, want)
	}
}

// A tool that is not on the surface cannot be called from a ChatGPT session,
// even with every switch on and even when it is registered for other clients.
func TestChatGPTSessionCannotCallUnpinnedTools(t *testing.T) {
	cs := chatGPTSession(t)
	for _, name := range []string{"run_in_job", "check_ubuntu_26_readiness", "open_ubuntu_26_fix_pr", "create_sandbox", "list_sandboxes", "create_volume"} {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
		if err == nil && (res == nil || !res.IsError) {
			t.Errorf("ChatGPT session called %s", name)
		}
	}
}

// Every pinned tool must still have a live handler, and that handler must
// accept every call the pinned schema allows: the live input schema keeps
// every pinned property with the same type and requires nothing the pinned
// one does not. The SDK validates arguments against the live schema.
func TestChatGPTPinnedToolsHaveCompatibleLiveHandlers(t *testing.T) {
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer platform.Close()
	res, err := newTestServerSession(t, platform).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	live := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		live[tool.Name] = tool
	}
	type schema struct {
		Properties map[string]map[string]any `json:"properties"`
		Required   []string                  `json:"required"`
	}
	decode := func(v any) schema {
		var s schema
		b, _ := json.Marshal(v)
		_ = json.Unmarshal(b, &s)
		return s
	}
	for _, p := range PinnedChatGPTSurface().Tools {
		l, ok := live[p.Name]
		if !ok {
			t.Errorf("pinned ChatGPT tool %s has no live handler; ChatGPT calls to it would fail.%s", p.Name, chatGPTChangeHowTo)
			continue
		}
		ps, ls := decode(p.InputSchema), decode(l.InputSchema)
		for name, prop := range ps.Properties {
			lp, ok := ls.Properties[name]
			if !ok {
				t.Errorf("%s: live input schema dropped %q, which ChatGPT may still send", p.Name, name)
				continue
			}
			if !reflect.DeepEqual(prop["type"], lp["type"]) {
				t.Errorf("%s.%s: live type %v, pinned type %v", p.Name, name, lp["type"], prop["type"])
			}
		}
		pinnedRequired := map[string]bool{}
		for _, r := range ps.Required {
			pinnedRequired[r] = true
		}
		for _, r := range ls.Required {
			if !pinnedRequired[r] {
				t.Errorf("%s: live input schema requires %q, which the ChatGPT definition does not", p.Name, r)
			}
		}
	}
}

// The pinned surface is model-facing text too: the same no-comparison rule as
// TestModelFacingTextMakesNoComparativeClaims.
func TestChatGPTSurfaceMakesNoComparativeClaims(t *testing.T) {
	s := PinnedChatGPTSurface()
	texts := map[string]string{"instructions": s.Instructions}
	for _, tool := range s.Tools {
		texts["tool "+tool.Name] = tool.Title + " " + tool.Description
		if tool.Annotations != nil {
			texts["tool "+tool.Name] += " " + tool.Annotations.Title
		}
	}
	for where, text := range texts {
		if m := comparativeClaim.FindString(text); m != "" {
			t.Errorf("ChatGPT surface %s contains the comparative claim %q", where, m)
		}
	}
}
