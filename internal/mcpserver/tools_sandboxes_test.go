package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testSbxID = "0a1b2c3d-0000-4000-8000-123456789abc"

// sbxToken makes a distinct bp_ token per test: the visibility cache is
// per process.
func sbxToken(t *testing.T) string {
	h := strings.Repeat("0", 64) + strings.ToLower(strings.ReplaceAll(t.Name(), "/", ""))
	var b strings.Builder
	for _, r := range h {
		if strings.ContainsRune("0123456789abcdef", r) {
			b.WriteRune(r)
		}
	}
	s := b.String()
	return "bp_" + s[len(s)-64:]
}

type sbxCall struct {
	method, path, query, auth, idem, ctype string
	body                                   []byte
}

// fakeSandboxPlatform is platform-api's sandbox API. quoteStatus answers the
// visibility probe.
func fakeSandboxPlatform(t *testing.T, quoteStatus int, answer func(c sbxCall) (int, string)) (*httptest.Server, func() []sbxCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []sbxCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c := sbxCall{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization"),
			idem: r.Header.Get("Idempotency-Key"), ctype: r.Header.Get("Content-Type"), body: b}
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		if r.URL.Path == "/api/v1/sandboxes/quote" {
			w.WriteHeader(quoteStatus)
			if quoteStatus == 200 {
				_, _ = w.Write([]byte(`{"size":"x64-2x","costPerMinuteUsd":0.0026,"costPerHourUsd":0.156,"billing":"per second"}`))
			}
			return
		}
		status, body := 200, `{}`
		if answer != nil {
			status, body = answer(c)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []sbxCall { mu.Lock(); defer mu.Unlock(); return append([]sbxCall(nil), calls...) }
}

func sessionWithToken(t *testing.T, platform *httptest.Server, token string) *mcp.ClientSession {
	t.Helper()
	return sessionWithOptions(t, platform, token, Options{})
}

func sessionWithOptions(t *testing.T, platform *httptest.Server, token string, opts Options) *mcp.ClientSession {
	t.Helper()
	srv := NewWithOptions(NewClient(platform.URL, token), opts)
	clientT, serverT := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := srv.Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

var sandboxToolNames = []string{"create_sandbox", "run_command", "get_command_result", "write_file", "read_file",
	"list_sandboxes", "pause_sandbox", "resume_sandbox", "delete_sandbox",
	"list_sandbox_regions", "fork_sandbox",
	"create_snapshot", "list_snapshots", "get_snapshot", "delete_snapshot",
	"create_preview_url", "list_preview_urls", "revoke_preview_url",
	"get_command_output", "kill_command", "list_processes", "restart_sandbox", "list_sandbox_sizes"}

// baseTools is what every session is offered: the read-only tools.
const baseTools = 13

func toolNames(t *testing.T, cs *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	out := map[string]*mcp.Tool{}
	for _, tl := range res.Tools {
		out[tl.Name] = tl
	}
	return out
}

// The sandbox tools are listed only for a bp_ token whose organization can use
// sandboxes; an OAuth session never even asks.
func TestSandboxToolsListedOnlyWhenAvailable(t *testing.T) {
	visible, calls := fakeSandboxPlatform(t, 200, nil)
	tools := toolNames(t, sessionWithToken(t, visible, sbxToken(t)))
	if len(tools) != baseTools+len(sandboxToolNames) {
		t.Fatalf("%d tools with sandboxes, want %d", len(tools), baseTools+len(sandboxToolNames))
	}
	for _, n := range sandboxToolNames {
		tl, ok := tools[n]
		if !ok {
			t.Fatalf("%s not listed", n)
		}
		a := tl.Annotations
		if tl.Title == "" || a == nil || a.Title != tl.Title || a.DestructiveHint == nil || a.OpenWorldHint == nil || tl.Description == "" {
			t.Errorf("%s: incomplete annotations %+v", n, a)
		}
	}
	if !*tools["delete_sandbox"].Annotations.DestructiveHint || tools["create_sandbox"].Annotations.ReadOnlyHint ||
		!tools["read_file"].Annotations.ReadOnlyHint || !*tools["run_command"].Annotations.OpenWorldHint {
		t.Error("sandbox annotations do not match what the tools do")
	}
	for _, n := range []string{"list_sandbox_regions", "list_snapshots", "get_snapshot", "list_preview_urls"} {
		if a := tools[n].Annotations; !a.ReadOnlyHint || *a.DestructiveHint {
			t.Errorf("%s must be read-only and not destructive: %+v", n, a)
		}
	}
	for _, n := range []string{"delete_snapshot", "revoke_preview_url"} {
		if a := tools[n].Annotations; a.ReadOnlyHint || !*a.DestructiveHint {
			t.Errorf("%s removes something and must say so: %+v", n, a)
		}
	}
	if a := tools["create_snapshot"].Annotations; a.ReadOnlyHint || *a.DestructiveHint {
		t.Errorf("create_snapshot: %+v", a)
	}
	if a := tools["create_preview_url"].Annotations; a.ReadOnlyHint || !*a.OpenWorldHint {
		t.Errorf("create_preview_url opens a port to the internet and must say so: %+v", a)
	}
	if got := calls(); len(got) != 1 || got[0].auth != "Bearer "+sbxToken(t) {
		t.Fatalf("probe calls: %+v", got)
	}
	// Cached: a second session for the same token does not probe again.
	toolNames(t, sessionWithToken(t, visible, sbxToken(t)))
	if n := len(calls()); n != 1 {
		t.Errorf("%d probes for one token, want 1 (cached)", n)
	}

	dark, darkCalls := fakeSandboxPlatform(t, 404, nil)
	other := "bp_" + strings.Repeat("e", 64)
	if n := len(toolNames(t, sessionWithToken(t, dark, other))); n != baseTools {
		t.Errorf("dark org: %d tools, want %d", n, baseTools)
	}
	oauth := strings.Repeat("a", 40)
	before := len(darkCalls())
	if n := len(toolNames(t, sessionWithToken(t, dark, oauth))); n != baseTools {
		t.Errorf("oauth session: %d tools, want %d", n, baseTools)
	}
	if len(darkCalls()) != before {
		t.Error("an OAuth session probed the sandbox API")
	}
	if strings.Contains(strings.ToLower(sessionWithToken(t, dark, other).InitializeResult().Instructions), "sandbox") {
		t.Error("the server instructions mention sandboxes (they must stay dark)")
	}
}

func decodeOut(t *testing.T, res *mcp.CallToolResult, v any) {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool error: %s", resultText(res))
	}
	if err := json.Unmarshal([]byte(resultText(res)), v); err != nil {
		t.Fatalf("decode %v: %s", err, resultText(res))
	}
}

func TestCreateSandboxAppliesTheChatDefaults(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 201, `{"id":"` + testSbxID + `","state":"ready","size":"x64-2x","costUsd":0,"costPerMinuteUsd":0.0026,"maxCostUsd":0.25,"timeoutSeconds":3600}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out sandboxOut
	decodeOut(t, callTool(t, cs, "create_sandbox", map[string]any{"name": "fix-412"}), &out)
	if out.ID != testSbxID || out.MaxCostUSD != 0.25 || out.CostPerMinuteUSD != 0.0026 {
		t.Fatalf("out: %+v", out)
	}
	c := calls()[1]
	var body map[string]any
	_ = json.Unmarshal(c.body, &body)
	if c.method != "POST" || c.path != "/api/v1/sandboxes" || c.idem == "" || body["timeoutSeconds"] != float64(3600) ||
		body["maxCostUsd"] != 0.25 || body["name"] != "fix-412" || body["metadata"].(map[string]any)["createdVia"] != "mcp" {
		t.Fatalf("create call: %+v %v", c, body)
	}
	if _, has := body["region"]; has {
		t.Error("region sent without being asked for")
	}
	for _, bad := range []map[string]any{{"max_cost_usd": 100}, {"max_cost_usd": 0}, {"timeout_minutes": 2000}} {
		if res := callTool(t, cs, "create_sandbox", bad); !res.IsError {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestRunCommandDoneRunningAndResult(t *testing.T) {
	n := 0
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		n++
		switch {
		case strings.HasSuffix(c.path, "/exec") && n == 1:
			return 200, "\n\n" + `{"id":1,"state":"done","exitCode":2,"stdout":"out","stderr":"err","durationMs":40}`
		case strings.HasSuffix(c.path, "/exec"):
			return 202, `{"id":2,"state":"delivered"}`
		default:
			return 200, `{"id":2,"state":"done","exitCode":0,"stdout":"later"}`
		}
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out commandOut
	decodeOut(t, callTool(t, cs, "run_command", map[string]any{"sandbox_id": testSbxID, "command": "make test", "timeout_seconds": 60}), &out)
	if out.State != "done" || out.ExitCode == nil || *out.ExitCode != 2 || out.Stdout != "out" {
		t.Fatalf("done: %+v", out)
	}
	var body map[string]any
	_ = json.Unmarshal(calls()[1].body, &body)
	if body["command"] != "make test" || body["waitSeconds"] != float64(120) || body["timeoutSeconds"] != float64(60) {
		t.Fatalf("exec body: %v", body)
	}
	decodeOut(t, callTool(t, cs, "run_command", map[string]any{"sandbox_id": testSbxID, "command": "sleep 500"}), &out)
	if out.State != "running" || out.CommandID != 2 {
		t.Fatalf("running: %+v", out)
	}
	decodeOut(t, callTool(t, cs, "get_command_result", map[string]any{"sandbox_id": testSbxID, "command_id": 2}), &out)
	last := calls()[len(calls())-1]
	if out.State != "done" || out.Stdout != "later" || last.path != "/api/v1/sandboxes/"+testSbxID+"/commands/2" || last.query != "waitSeconds=120" {
		t.Fatalf("result: %+v %+v", out, last)
	}
	if res := callTool(t, cs, "run_command", map[string]any{"sandbox_id": "../../x", "command": "ls"}); !res.IsError {
		t.Error("a bad sandbox id was accepted")
	}
}

func TestSandboxFiles(t *testing.T) {
	binary := []byte{0xff, 0x00, 0xfe}
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		if c.method == "PUT" {
			return 200, `{"id":3,"state":"done","bytes":` + string(rune('0'+len(c.body))) + `}`
		}
		if strings.Contains(c.query, "bin") {
			return 200, string(binary)
		}
		return 200, "hello\n"
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var w writeFileOutput
	decodeOut(t, callTool(t, cs, "write_file", map[string]any{"sandbox_id": testSbxID, "path": "/root/a.txt", "content": "hello"}), &w)
	c := calls()[1]
	if w.Bytes != 5 || c.method != "PUT" || c.query != "path=%2Froot%2Fa.txt" || string(c.body) != "hello" || c.ctype != "application/octet-stream" {
		t.Fatalf("write: %+v %+v", w, c)
	}
	decodeOut(t, callTool(t, cs, "write_file", map[string]any{"sandbox_id": testSbxID, "path": "/root/b", "content": base64.StdEncoding.EncodeToString(binary), "encoding": "base64"}), &w)
	if string(calls()[2].body) != string(binary) {
		t.Fatal("base64 content not decoded before the upload")
	}
	var r readFileOutput
	decodeOut(t, callTool(t, cs, "read_file", map[string]any{"sandbox_id": testSbxID, "path": "/root/a.txt"}), &r)
	if r.Content != "hello\n" || r.Encoding != "utf-8" {
		t.Fatalf("text read: %+v", r)
	}
	decodeOut(t, callTool(t, cs, "read_file", map[string]any{"sandbox_id": testSbxID, "path": "/root/bin"}), &r)
	if r.Encoding != "base64" || r.Content != base64.StdEncoding.EncodeToString(binary) {
		t.Fatalf("binary read: %+v", r)
	}
	if res := callTool(t, cs, "read_file", map[string]any{"sandbox_id": testSbxID, "path": "relative"}); !res.IsError {
		t.Error("a relative path was accepted")
	}
}

func TestSandboxLifecycleToolsAndSpendCapError(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		switch {
		case c.method == "GET" && c.path == "/api/v1/sandboxes":
			return 200, `{"sandboxes":[{"id":"` + testSbxID + `","state":"paused","costUsd":0.25,"maxCostUsd":0.25,"pauseReason":"cost_cap"}]}`
		case strings.HasSuffix(c.path, "/resume") && len(c.body) <= 2:
			return 402, `{"error":"spend cap reached","reason":"cost_cap_reached"}`
		case strings.HasSuffix(c.path, "/resume"):
			return 202, `{"id":"` + testSbxID + `","state":"resuming","maxCostUsd":1}`
		case strings.HasSuffix(c.path, "/pause"):
			return 202, `{"id":"` + testSbxID + `","state":"pausing"}`
		default:
			return 200, `{"id":"` + testSbxID + `","state":"deleting"}`
		}
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var l listSandboxesOutput
	decodeOut(t, callTool(t, cs, "list_sandboxes", nil), &l)
	if len(l.Sandboxes) != 1 || l.Sandboxes[0].PauseReason != "cost_cap" || l.Sandboxes[0].CostUSD != 0.25 {
		t.Fatalf("list: %+v", l)
	}
	res := callTool(t, cs, "resume_sandbox", map[string]any{"sandbox_id": testSbxID})
	if !res.IsError || !strings.Contains(resultText(res), "higher max_cost_usd") {
		t.Fatalf("resume at the cap: %s", resultText(res))
	}
	var s sandboxOut
	decodeOut(t, callTool(t, cs, "resume_sandbox", map[string]any{"sandbox_id": testSbxID, "max_cost_usd": 1}), &s)
	if s.State != "resuming" || s.MaxCostUSD != 1 {
		t.Fatalf("resume: %+v", s)
	}
	decodeOut(t, callTool(t, cs, "pause_sandbox", map[string]any{"sandbox_id": testSbxID}), &s)
	decodeOut(t, callTool(t, cs, "delete_sandbox", map[string]any{"sandbox_id": testSbxID}), &s)
	all := calls()
	if last := all[len(all)-1]; last.method != "DELETE" || last.path != "/api/v1/sandboxes/"+testSbxID {
		t.Fatalf("delete call: %+v", last)
	}
}

// The no-comparative-claims rule covers the sandbox tools too.
func TestSandboxToolTextMakesNoComparativeClaims(t *testing.T) {
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	banned := regexp.MustCompile(`(?i)\bfaster\b|\bcheaper\b|\bhalf the cost\b|\bbetter than\b|\bsav(e|ed|es|ing|ings)\b|\bspeed-?up\b|\be2b\b|\bdaytona\b|\bmodal\b|—`)
	tools := toolNames(t, sessionWithToken(t, platform, sbxToken(t)))
	for _, name := range sandboxToolNames {
		tl := tools[name]
		if m := banned.FindString(tl.Title + " " + tl.Description); m != "" {
			t.Errorf("%s: %q", name, m)
		}
	}
}

// A deleted sandbox is not offered a resume, and an unknown command id says
// so (synthetic suite, 2026-12-14: both read as a paused sandbox, or a
// missing one).
func TestSandboxErrorDeletedAndUnknownCommand(t *testing.T) {
	deleted := (&SandboxError{Status: 409, Msg: "the sandbox was deleted; create a new one", Reason: "deleted"}).Error()
	if strings.Contains(deleted, "resume_sandbox first") || !strings.Contains(deleted, "create_sandbox") {
		t.Fatalf("deleted: %s", deleted)
	}
	cmd := (&SandboxError{Status: 404, Msg: "command not found in this sandbox", Reason: "command_not_found"}).Error()
	if !strings.Contains(cmd, "command not found") || !strings.Contains(cmd, "run_command") {
		t.Fatalf("command: %s", cmd)
	}
	paused := (&SandboxError{Status: 409, Msg: "sandbox is not in a state that allows this", Reason: "paused"}).Error()
	if !strings.Contains(paused, "resume_sandbox") {
		t.Fatalf("paused lost its hint: %s", paused)
	}
}

func TestForkSandboxTool(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 201, `{"sourceId":"` + testSbxID + `","sourceFrozenMs":240,` +
			`"sandboxes":[{"id":"0a1b2c3d-0000-4000-8000-0000000000c1","name":"try-1","state":"ready"}],` +
			`"errors":[{"index":2,"error":"at most 30 creates a minute","reason":"create_rate_limit"}]}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out forkSandboxOut
	decodeOut(t, callTool(t, cs, "fork_sandbox", map[string]any{"sandbox_id": testSbxID, "count": 2, "name_prefix": "try"}), &out)
	var c sbxCall
	for _, x := range calls() {
		if strings.HasSuffix(x.path, "/fork") {
			c = x
		}
	}
	var body map[string]any
	_ = json.Unmarshal(c.body, &body)
	if c.method != "POST" || c.path != "/api/v1/sandboxes/"+testSbxID+"/fork" || c.idem == "" ||
		body["count"] != float64(2) || body["namePrefix"] != "try" || body["waitSeconds"] != float64(45) {
		t.Fatalf("request %+v %v", c, body)
	}
	if out.SourceFrozenMs != 240 || len(out.Sandboxes) != 1 || out.Sandboxes[0].Name != "try-1" || len(out.Errors) != 1 || out.Errors[0].Index != 2 {
		t.Fatalf("out %+v", out)
	}
	for _, bad := range []map[string]any{
		{"sandbox_id": testSbxID, "count": 0},
		{"sandbox_id": testSbxID, "count": 21},
		{"sandbox_id": "nope", "count": 2},
	} {
		if res := callTool(t, cs, "fork_sandbox", bad); !res.IsError {
			t.Errorf("%v was accepted", bad)
		}
	}
}
