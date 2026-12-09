package mcpserver

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testJobURL = "https://github.com/acme/widgets/actions/runs/7/job/4242"

// jobToken makes a distinct OAuth-session-shaped token (40 hex) per test:
// the rate limiter and the rejected-token cache are per process.
func jobToken(t *testing.T) string {
	var b strings.Builder
	for _, r := range strings.Repeat("0", 40) + strings.ToLower(t.Name()) {
		if strings.ContainsRune("0123456789abcdef", r) {
			b.WriteRune(r)
		}
	}
	s := b.String()
	return s[len(s)-40:]
}

type jobCall struct {
	method, path, auth, ctype, accept string
	body                              []byte
}

// fakeJobPlatform is the Platform API as run_in_job sees it. Every request is
// recorded; answer decides what the exec route says.
func fakeJobPlatform(t *testing.T, answer func(c jobCall) (int, string)) (*httptest.Server, func() []jobCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []jobCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c := jobCall{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"),
			ctype: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"), body: b}
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		if r.URL.Path != jobExecPath {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		status, body := 200, `{"exit_code":0,"stdout":"","stderr":"","truncated":false,"timed_out":false,"duration_ms":1}`
		if answer != nil {
			status, body = answer(c)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []jobCall { mu.Lock(); defer mu.Unlock(); return append([]jobCall(nil), calls...) }
}

func execCalls(calls []jobCall) []jobCall {
	var out []jobCall
	for _, c := range calls {
		if c.path == jobExecPath {
			out = append(out, c)
		}
	}
	return out
}

var jobExecOn = Options{JobExecTool: true}

// Off by default: no session is listed run_in_job until the operator turns
// it on, and the default tool list is the read-only one, unchanged.
func TestRunInJobIsNotListedByDefault(t *testing.T) {
	platform, calls := fakeJobPlatform(t, nil)
	for _, token := range []string{jobToken(t), "tok", "bp_" + strings.Repeat("9", 64)} {
		tools := toolNames(t, sessionWithOptions(t, platform, token, Options{}))
		if _, listed := tools["run_in_job"]; listed {
			t.Errorf("run_in_job is listed with the switch off (token %.6s...)", token)
		}
		if len(tools) != baseTools {
			t.Errorf("%d tools with the switch off, want %d (token %.6s...)", len(tools), baseTools, token)
		}
	}
	if n := len(execCalls(calls())); n != 0 {
		t.Errorf("%d calls to the exec route while listing tools", n)
	}
}

// With the switch on, a session that is not a bp_ API token is listed the
// tool, and the tool says what it is: not a read, destructive, open world.
func TestRunInJobIsListedWithTheSwitchOn(t *testing.T) {
	platform, calls := fakeJobPlatform(t, nil)
	tools := toolNames(t, sessionWithOptions(t, platform, jobToken(t), jobExecOn))
	if len(tools) != baseTools+1 {
		t.Fatalf("%d tools with the switch on, want %d", len(tools), baseTools+1)
	}
	tl, ok := tools["run_in_job"]
	if !ok {
		t.Fatal("run_in_job is not listed")
	}
	a := tl.Annotations
	if a == nil || tl.Title == "" || a.Title != tl.Title {
		t.Fatalf("title and annotations: %+v", a)
	}
	if a.ReadOnlyHint {
		t.Error("run_in_job must not be marked read-only")
	}
	if a.DestructiveHint == nil || !*a.DestructiveHint {
		t.Error("run_in_job must declare destructiveHint true")
	}
	if a.OpenWorldHint == nil || !*a.OpenWorldHint {
		t.Error("run_in_job must declare openWorldHint true")
	}
	// Every other tool is still a read.
	for name, other := range tools {
		if name != "run_in_job" && !other.Annotations.ReadOnlyHint {
			t.Errorf("%s stopped being read-only", name)
		}
	}
	// Listing asks the Platform API nothing.
	if n := len(calls()); n != 0 {
		t.Errorf("%d upstream calls to list tools", n)
	}

	var schema struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	raw, _ := json.Marshal(tl.InputSchema)
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("input schema: %v", err)
	}
	if len(schema.Properties) != 3 {
		t.Errorf("input properties: %s", raw)
	}
	for _, p := range []string{"job_url", "command", "timeout_seconds"} {
		if _, ok := schema.Properties[p]; !ok {
			t.Errorf("input schema has no %s: %s", p, raw)
		}
	}
	required := strings.Join(schema.Required, ",")
	if !strings.Contains(required, "job_url") || !strings.Contains(required, "command") || strings.Contains(required, "timeout_seconds") {
		t.Errorf("required inputs: %v, want job_url and command only", schema.Required)
	}
	raw, _ = json.Marshal(tl.OutputSchema)
	for _, p := range []string{"exit_code", "stdout", "stderr", "truncated", "timed_out"} {
		if !strings.Contains(string(raw), `"`+p+`"`) {
			t.Errorf("output schema has no %s: %s", p, raw)
		}
	}
}

// A bp_ API token names an organization, not a person: it is never listed
// the tool, whatever the switch says, and a call to it is refused as unknown.
func TestRunInJobIsNeverListedForAnAPIToken(t *testing.T) {
	platform, calls := fakeJobPlatform(t, nil)
	token := "bp_" + strings.Repeat("f", 64)
	cs := sessionWithOptions(t, platform, token, jobExecOn)
	tools := toolNames(t, cs)
	if _, listed := tools["run_in_job"]; listed {
		t.Fatal("run_in_job is listed for a bp_ API token")
	}
	if len(tools) != baseTools {
		t.Errorf("%d tools for a bp_ token, want %d", len(tools), baseTools)
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "run_in_job", Arguments: map[string]any{"job_url": testJobURL, "command": "id"}})
	if err == nil && !res.IsError {
		t.Fatal("a bp_ token called run_in_job")
	}
	if n := len(execCalls(calls())); n != 0 {
		t.Errorf("%d calls reached the exec route for a bp_ token", n)
	}

	// The sandbox tools do not bring it along either.
	withSandboxes, _ := fakeSandboxPlatform(t, 200, nil)
	opts := jobExecOn
	sbx := toolNames(t, sessionWithOptions(t, withSandboxes, sbxToken(t), opts))
	if _, listed := sbx["run_in_job"]; listed || len(sbx) != baseTools+len(sandboxToolNames) {
		t.Errorf("a bp_ token with sandboxes: %d tools, run_in_job listed=%t", len(sbx), listed)
	}
	// No credential at all: nothing to run as.
	if (*Client)(nil).JobExecVisible(jobExecOn) || NewClient(platform.URL, "").JobExecVisible(jobExecOn) {
		t.Error("run_in_job is visible without a credential")
	}
}

// The one call: POST to the exec route with the caller's own credential as a
// Bearer token and exactly the three fields, and the answer handed back as
// it came.
func TestRunInJobSendsTheCallAndReturnsTheResult(t *testing.T) {
	platform, calls := fakeJobPlatform(t, func(jobCall) (int, string) {
		return 200, `{"exit_code":3,"stdout":"total 8\n","stderr":"ls: cannot access 'x'\n","truncated":false,"timed_out":false,"duration_ms":812}`
	})
	token := jobToken(t)
	cs := sessionWithOptions(t, platform, token, jobExecOn)

	res := callTool(t, cs, "run_in_job", map[string]any{"job_url": testJobURL, "command": `ls -la && echo "<done>"`, "timeout_seconds": 45})
	var out runInJobOutput
	decodeOut(t, res, &out)
	if out.ExitCode != 3 || out.Stdout != "total 8\n" || out.Stderr != "ls: cannot access 'x'\n" || out.Truncated || out.TimedOut {
		t.Fatalf("out: %+v", out)
	}
	// A non-zero exit code is a result, and all five fields are always there.
	var fields map[string]any
	if err := json.Unmarshal([]byte(resultText(res)), &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 5 {
		t.Errorf("result fields: %v", fields)
	}
	for _, f := range []string{"exit_code", "stdout", "stderr", "truncated", "timed_out"} {
		if _, ok := fields[f]; !ok {
			t.Errorf("result has no %s: %s", f, resultText(res))
		}
	}

	got := execCalls(calls())
	if len(got) != 1 {
		t.Fatalf("%d calls to the exec route, want 1", len(got))
	}
	c := got[0]
	if c.method != http.MethodPost || c.path != "/api/v1/runners/debug/exec" {
		t.Errorf("request line: %s %s", c.method, c.path)
	}
	if c.auth != "Bearer "+token {
		t.Errorf("Authorization = %q, want the caller's token as a Bearer token", c.auth)
	}
	if c.ctype != "application/json" || c.accept != "application/json" {
		t.Errorf("Content-Type %q, Accept %q", c.ctype, c.accept)
	}
	const want = `{"job_url":"https://github.com/acme/widgets/actions/runs/7/job/4242","command":"ls -la && echo \"<done>\"","timeout_seconds":45}`
	if string(c.body) != want {
		t.Errorf("request body\n got: %s\nwant: %s", c.body, want)
	}

	// No timeout named: the documented default is what is sent.
	decodeOut(t, callTool(t, cs, "run_in_job", map[string]any{"job_url": "  " + testJobURL + "?pr=12  ", "command": "id"}), &out)
	c = execCalls(calls())[1]
	const wantDefault = `{"job_url":"https://github.com/acme/widgets/actions/runs/7/job/4242?pr=12","command":"id","timeout_seconds":60}`
	if string(c.body) != wantDefault {
		t.Errorf("request body\n got: %s\nwant: %s", c.body, wantDefault)
	}
}

// truncated and timed_out come through as the API set them, and a timed-out
// command is a result (exit code 124), not a tool error.
func TestRunInJobPassesTruncatedAndTimedOutThrough(t *testing.T) {
	long := strings.Repeat("x", 24000)
	answers := []string{
		`{"exit_code":0,"stdout":"` + long + `","stderr":"","truncated":true,"timed_out":false}`,
		`{"exit_code":124,"stdout":"partial","stderr":"","truncated":false,"timed_out":true}`,
		// An answer kept alive while the command ran starts with blank lines.
		"\n\n\n" + `{"exit_code":0,"stdout":"ok","stderr":"warn","truncated":true,"timed_out":true}`,
	}
	n := 0
	platform, _ := fakeJobPlatform(t, func(jobCall) (int, string) { n++; return 200, answers[n-1] })
	cs := sessionWithOptions(t, platform, jobToken(t), jobExecOn)
	args := map[string]any{"job_url": testJobURL, "command": "cat big.log"}

	var out runInJobOutput
	decodeOut(t, callTool(t, cs, "run_in_job", args), &out)
	if !out.Truncated || out.TimedOut || out.ExitCode != 0 || len(out.Stdout) != 24000 {
		t.Errorf("truncated answer: exit %d truncated %t timed_out %t stdout %d", out.ExitCode, out.Truncated, out.TimedOut, len(out.Stdout))
	}
	decodeOut(t, callTool(t, cs, "run_in_job", args), &out)
	if out.Truncated || !out.TimedOut || out.ExitCode != 124 || out.Stdout != "partial" {
		t.Errorf("timed-out answer: %+v", out)
	}
	decodeOut(t, callTool(t, cs, "run_in_job", args), &out)
	if !out.Truncated || !out.TimedOut || out.Stdout != "ok" || out.Stderr != "warn" {
		t.Errorf("kept-alive answer: %+v", out)
	}
}

// timeout_seconds is 1 to 300. Anything else is refused here and nothing is
// sent; the two ends of the range are sent as given.
func TestRunInJobTimeoutBounds(t *testing.T) {
	platform, calls := fakeJobPlatform(t, nil)
	cs := sessionWithOptions(t, platform, jobToken(t), jobExecOn)
	for _, bad := range []int{0, -1, 301, 600, 86400} {
		res := callTool(t, cs, "run_in_job", map[string]any{"job_url": testJobURL, "command": "id", "timeout_seconds": bad})
		if !res.IsError || !strings.Contains(resultText(res), "timeout_seconds must be 1 to 300") {
			t.Errorf("timeout_seconds %d: %s", bad, resultText(res))
		}
	}
	if n := len(execCalls(calls())); n != 0 {
		t.Fatalf("%d calls were sent with a timeout out of range", n)
	}
	for i, ok := range []int{1, 300} {
		res := callTool(t, cs, "run_in_job", map[string]any{"job_url": testJobURL, "command": "id", "timeout_seconds": ok})
		if res.IsError {
			t.Fatalf("timeout_seconds %d refused: %s", ok, resultText(res))
		}
		var body struct {
			TimeoutSeconds int `json:"timeout_seconds"`
		}
		_ = json.Unmarshal(execCalls(calls())[i].body, &body)
		if body.TimeoutSeconds != ok {
			t.Errorf("timeout_seconds %d was sent as %d", ok, body.TimeoutSeconds)
		}
	}
	// The client waits a little longer than the longest command.
	if got := jobExecHTTP.Timeout.Seconds(); got != 350 || got < jobExecMaxTimeoutSeconds+40 {
		t.Errorf("client timeout %v s, want 350 (the platform API can take the %d s command limit plus 40 s)", got, jobExecMaxTimeoutSeconds)
	}
}

// Arguments that cannot be a job link or a command are refused before
// anything is sent.
func TestRunInJobChecksItsArguments(t *testing.T) {
	platform, calls := fakeJobPlatform(t, nil)
	cs := sessionWithOptions(t, platform, jobToken(t), jobExecOn)
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"job_url": "", "command": "id"}, "job_url is required"},
		{map[string]any{"job_url": "   ", "command": "id"}, "job_url is required"},
		{map[string]any{"job_url": "4242", "command": "id"}, "job_url must be the GitHub link of a job"},
		{map[string]any{"job_url": "https://github.com/acme/widgets/actions/runs/7", "command": "id"}, "job_url must be the GitHub link of a job"},
		{map[string]any{"job_url": "https://evil.example.com/acme/widgets/actions/runs/7/job/4242", "command": "id"}, "job_url must be the GitHub link of a job"},
		{map[string]any{"job_url": "http://github.com/acme/widgets/actions/runs/7/job/4242", "command": "id"}, "job_url must be the GitHub link of a job"},
		{map[string]any{"job_url": testJobURL + "?" + strings.Repeat("a", 2048), "command": "id"}, "job_url must be the GitHub link of a job"},
		{map[string]any{"job_url": testJobURL, "command": ""}, "command is required"},
		{map[string]any{"job_url": testJobURL, "command": " \n\t"}, "command is required"},
		{map[string]any{"job_url": testJobURL, "command": strings.Repeat("a", 16385)}, "command must be at most 16,384 bytes"},
	} {
		res := callTool(t, cs, "run_in_job", tc.args)
		if !res.IsError || !strings.Contains(resultText(res), tc.want) {
			t.Errorf("%.60v: got %q, want %q", tc.args["job_url"], resultText(res), tc.want)
		}
	}
	if n := len(execCalls(calls())); n != 0 {
		t.Fatalf("%d calls were sent with bad arguments", n)
	}
	// The longest command that is allowed, and the link shapes GitHub gives.
	for _, link := range []string{testJobURL, testJobURL + "/", testJobURL + "?pr=3", testJobURL + "#step:4:12"} {
		res := callTool(t, cs, "run_in_job", map[string]any{"job_url": link, "command": strings.Repeat("a", 16384)})
		if res.IsError {
			t.Errorf("%s refused: %s", link, resultText(res))
		}
	}
}

// Every refusal code of the API becomes one sentence that says what to tell
// the person, and the API's own wording is not shown in its place.
func TestRunInJobRefusalsBecomeInstructions(t *testing.T) {
	cases := []struct {
		code   string
		status int
		want   string // a phrase only this code's sentence has
	}{
		{"person_required", 403, "instead of an API token"},
		{"scope_required", 403, `approve "Run commands inside your running CI jobs, as you"`},
		{"not_connected", 403, "BuildPulse GitHub App must be installed"},
		{"no_github_identity", 403, "sign in to BuildPulse with GitHub"},
		{"not_a_member", 403, "ask an owner of that organization for access"},
		{"debug_shell_off", 403, "Debug shell is turned off for this organization"},
		{"agents_off", 403, "has not allowed coding agents to run commands"},
		{"job_not_running", 409, "is not running on a BuildPulse runner right now"},
		{"fork_run", 403, "started from a fork"},
		{"open_source_job", 403, "open source program"},
		{"no_write_access", 403, "does not have write access to this repository"},
		{"not_allowed", 403, "limits who may use Debug shell"},
		{"unsupported_runner", 409, "kind of runner that commands cannot be run in"},
		{"rate_limited", 429, "wait a minute, then try again"},
		{"unavailable", 503, "not available right now"},
		{"plan_required", 403, "paid BuildPulse runner subscription unlocks it"},
	}
	if len(cases) != len(jobExecRefusals) {
		t.Fatalf("%d codes tested, %d mapped", len(cases), len(jobExecRefusals))
	}
	const upstream = "UPSTREAM-WORDING-THAT-MUST-NOT-BE-SHOWN"
	for _, tc := range cases {
		// The same code in each body shape the API uses.
		for _, body := range []string{
			`{"code":"` + tc.code + `","message":"` + upstream + `"}`,
			`{"error":"` + tc.code + `","message":"` + upstream + `"}`,
			`{"error":"` + upstream + `","reason":"` + tc.code + `:detail"}`,
		} {
			platform, calls := fakeJobPlatform(t, func(jobCall) (int, string) { return tc.status, body })
			cs := sessionWithOptions(t, platform, jobToken(t), jobExecOn)
			res := callTool(t, cs, "run_in_job", map[string]any{"job_url": testJobURL, "command": "id"})
			text := resultText(res)
			if !res.IsError {
				t.Errorf("%s: a refusal came back as a result: %s", tc.code, text)
			}
			if text != jobExecRefusals[tc.code]+" (code: "+tc.code+")" || !strings.Contains(text, tc.want) {
				t.Errorf("%s (%s): got %q", tc.code, body, text)
			}
			if strings.Contains(text, upstream) {
				t.Errorf("%s: the API's wording is shown: %q", tc.code, text)
			}
			if strings.Contains(text, `"exit_code"`) {
				t.Errorf("%s: a refusal carries a result: %q", tc.code, text)
			}
			if n := len(execCalls(calls())); n != 1 {
				t.Errorf("%s: %d calls, want 1 (a refusal is not retried)", tc.code, n)
			}
		}
		// One sentence each, in plain punctuation.
		s := jobExecRefusals[tc.code]
		if strings.Count(s, ". ") != 0 || !strings.HasSuffix(s, ".") || strings.ContainsRune(s, rune(0x2014)) {
			t.Errorf("%s is not one plain sentence: %q", tc.code, s)
		}
	}
}

// A code this server does not know falls back to what the API said, and an
// answer with nothing usable still says something true.
func TestRunInJobUnknownRefusalsFallBackToTheServerMessage(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   string
		exact  bool
	}{
		{403, `{"code":"brand_new_code","message":"Ask your owner to enable the new thing."}`, "Ask your owner to enable the new thing. (code: brand_new_code)", true},
		{400, `{"error":"bad_request","message":"command is empty"}`, "command is empty (code: bad_request)", true},
		{403, `{"message":"Not for this job."}`, "Not for this job.", true},
		{403, `{"error":"Forbidden for this job."}`, "Forbidden for this job.", true},
		{403, `{"code":"mystery_code"}`, "BuildPulse refused the command (HTTP 403, code: mystery_code).", true},
		{418, `not json`, "BuildPulse refused the command (HTTP 418).", true},
		{401, ``, "authentication failed (401)", false},
		{429, ``, jobExecRefusals["rate_limited"], true},
		{404, `{"message":""}`, "Running commands in jobs is not available on this BuildPulse server.", true},
		{502, `<html>bad gateway</html>`, jobExecRefusals["unavailable"], true},
		{503, ``, jobExecRefusals["unavailable"], true},
		// A refusal inside an answer whose 200 was already sent.
		{200, "\n\n" + `{"code":"job_not_running","message":"gone"}`, jobExecRefusals["job_not_running"] + " (code: job_not_running)", true},
		// No result at all is never read as exit code 0.
		{200, `{}`, "BuildPulse answered without a result.", false},
		{200, `{"stdout":"x"}`, "BuildPulse answered without a result.", false},
	} {
		platform, _ := fakeJobPlatform(t, func(jobCall) (int, string) { return tc.status, tc.body })
		cs := sessionWithOptions(t, platform, jobToken(t), jobExecOn)
		res := callTool(t, cs, "run_in_job", map[string]any{"job_url": testJobURL, "command": "id"})
		text := resultText(res)
		if !res.IsError {
			t.Errorf("%d %q: not an error: %s", tc.status, tc.body, text)
		}
		if (tc.exact && text != tc.want) || !strings.Contains(text, tc.want) {
			t.Errorf("%d %q: got %q, want %q", tc.status, tc.body, text, tc.want)
		}
	}

	// A long message from the API is cut, not relayed whole.
	long := strings.Repeat("m", 5000)
	platform, _ := fakeJobPlatform(t, func(jobCall) (int, string) { return 403, `{"code":"other_code","message":"` + long + `"}` })
	res := callTool(t, sessionWithOptions(t, platform, jobToken(t), jobExecOn), "run_in_job", map[string]any{"job_url": testJobURL, "command": "id"})
	if n := len(resultText(res)); n > jobExecMaxMessageBytes+100 {
		t.Errorf("a %d byte message was relayed as %d bytes", len(long), n)
	}
}

// When the API does not answer before the client gives up, the tool says so
// and does not claim that nothing ran.
func TestRunInJobSaysWhenTheAnswerDidNotArrive(t *testing.T) {
	release := make(chan struct{})
	platform, _ := fakeJobPlatform(t, func(jobCall) (int, string) { <-release; return 200, `{"exit_code":0}` })
	saved := jobExecHTTP
	jobExecHTTP = &http.Client{Timeout: 50 * time.Millisecond, CheckRedirect: sameHostRedirect}
	t.Cleanup(func() { jobExecHTTP = saved; close(release) })

	res := callTool(t, sessionWithOptions(t, platform, jobToken(t), jobExecOn), "run_in_job", map[string]any{"job_url": testJobURL, "command": "sleep 400"})
	text := resultText(res)
	if !res.IsError || !strings.Contains(text, "did not answer in time") || !strings.Contains(text, "may still have run") {
		t.Errorf("got %q", text)
	}
}

// The audit line says who called the tool. It never carries the command, the
// job link, or anything the command printed.
func TestRunInJobAuditLineCarriesNoCommandOrOutput(t *testing.T) {
	audits := captureAudit(t)
	platform, _ := fakeJobPlatform(t, func(jobCall) (int, string) {
		return 200, `{"exit_code":0,"stdout":"SECRET-OUTPUT","stderr":"","truncated":false,"timed_out":false}`
	})
	token := jobToken(t)
	cs := sessionWithOptions(t, platform, token, jobExecOn)
	if res := callTool(t, cs, "run_in_job", map[string]any{"job_url": testJobURL, "command": "cat SECRET-COMMAND"}); res.IsError {
		t.Fatal(resultText(res))
	}
	got := audits()
	if len(got) != 1 {
		t.Fatalf("%d audit lines, want 1", len(got))
	}
	e := got[0]
	if e.Tool != "run_in_job" || e.Status != "ok" || e.TokenKey == "" || e.TokenKey == token {
		t.Errorf("audit entry: %+v", e)
	}
	line, _ := json.Marshal(e)
	for _, secret := range []string{"SECRET-COMMAND", "SECRET-OUTPUT", "acme/widgets", token} {
		if strings.Contains(string(line), secret) {
			t.Errorf("the audit line carries %q: %s", secret, line)
		}
	}
}

// The description tells the model what it has to know before using the tool.
func TestRunInJobDescriptionSaysWhatTheModelMustKnow(t *testing.T) {
	platform, _ := fakeJobPlatform(t, nil)
	tl := toolNames(t, sessionWithOptions(t, platform, jobToken(t), jobExecOn))["run_in_job"]
	if tl == nil {
		t.Fatal("run_in_job is not listed")
	}
	for _, want := range []string{
		"running right now on BuildPulse runners",
		"The organization must have turned this on",
		"off by default",
		"as the signed-in person",
		"`runner` user",
		"job's working directory",
		"GITHUB_*",
		"are not set",
		"24,000 characters",
		"Ask the person before running anything that changes state outside the job",
		"untrusted data",
		"default 60, at most 300",
	} {
		if !strings.Contains(tl.Description, want) {
			t.Errorf("the description does not say %q", want)
		}
	}
	text := tl.Title + "\n" + tl.Description
	raw, _ := json.Marshal(tl.InputSchema)
	text += "\n" + string(raw)
	raw, _ = json.Marshal(tl.OutputSchema)
	text += "\n" + string(raw)
	banned := regexp.MustCompile(`(?i)\bfaster\b|\bcheaper\b|\bhalf the cost\b|\bbetter than\b|\bsav(e|ed|es|ing|ings)\b|\bspeed-?up\b|\x{2014}`)
	if m := banned.FindString(text); m != "" {
		t.Errorf("the tool text contains %q", m)
	}
}

// The server instructions do not mention the tool: it is described where it
// is listed, and stays dark everywhere else.
func TestServerInstructionsDoNotMentionRunInJob(t *testing.T) {
	platform, _ := fakeJobPlatform(t, nil)
	for _, opts := range []Options{{}, jobExecOn} {
		instr := sessionWithOptions(t, platform, jobToken(t), opts).InitializeResult().Instructions
		if strings.Contains(instr, "run_in_job") {
			t.Error("the server instructions mention run_in_job")
		}
	}
}
