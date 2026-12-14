package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCreateSandboxSize(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 201, `{"id":"` + testSbxID + `","state":"ready","size":"x64-8x","costPerMinuteUsd":0.0104,"maxCostUsd":1}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))

	// The schema offers exactly the six sizes.
	b, _ := json.Marshal(toolNames(t, cs)["create_sandbox"].InputSchema)
	var schema struct {
		Properties map[string]struct {
			Enum        []string `json:"enum"`
			Description string   `json:"description"`
		} `json:"properties"`
	}
	_ = json.Unmarshal(b, &schema)
	size := schema.Properties["size"]
	if strings.Join(size.Enum, ",") != "x64-1x,x64-2x,x64-4x,x64-8x,x64-16x,x64-32x" {
		t.Errorf("size enum: %v", size.Enum)
	}
	for _, want := range []string{"x64-32x (32 vCPU, 64 GiB, $0.0416 a minute)", "x64-1x (1 vCPU, 2 GiB, $0.0013 a minute)", "default x64-2x"} {
		if !strings.Contains(size.Description, want) {
			t.Errorf("size description does not say %q: %s", want, size.Description)
		}
	}

	var out sandboxOut
	decodeOut(t, callTool(t, cs, "create_sandbox", map[string]any{"size": "x64-8x", "max_cost_usd": 1}), &out)
	if out.Size != "x64-8x" {
		t.Fatalf("out: %+v", out)
	}
	var body map[string]any
	_ = json.Unmarshal(calls()[len(calls())-1].body, &body)
	if body["size"] != "x64-8x" {
		t.Fatalf("size not sent: %v", body)
	}
	// No size: the API's default applies, nothing is sent.
	decodeOut(t, callTool(t, cs, "create_sandbox", map[string]any{"name": "plain"}), &out)
	body = nil
	_ = json.Unmarshal(calls()[len(calls())-1].body, &body)
	if _, has := body["size"]; has {
		t.Errorf("size sent without being asked for: %v", body)
	}
	// The handler refuses an unknown size before any call, whatever the schema did.
	before := len(calls())
	if _, _, err := createSandbox(NewClient(platform.URL, sbxToken(t)))(context.Background(), nil, createSandboxInput{Size: "x64-64x"}); err == nil ||
		!strings.Contains(err.Error(), "x64-32x") {
		t.Errorf("x64-64x: %v", err)
	}
	if len(calls()) != before {
		t.Error("an unknown size reached the API")
	}
}

func TestSandboxSizeErrorsSayWhatToDo(t *testing.T) {
	cases := map[string]string{
		`{"error":"size not offered","reason":"size_unavailable_in_region"}`: "list_sandbox_sizes",
		`{"error":"bad size","reason":"unknown_size"}`:                       "x64-16x",
	}
	for body, want := range cases {
		platform, _ := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) { return 400, body })
		res := callTool(t, sessionWithToken(t, platform, sbxToken(t)), "create_sandbox", map[string]any{"size": "x64-32x"})
		if !res.IsError || !strings.Contains(resultText(res), want) {
			t.Errorf("%s: %s", body, resultText(res))
		}
	}
}

func TestRunCommandBackground(t *testing.T) {
	old := false
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		if old {
			return 409, `{"error":"conflict","reason":"background_not_supported_restart_sandbox"}`
		}
		return 202, `{"id":7,"state":"pending","background":true,"pid":4242}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out commandOut
	decodeOut(t, callTool(t, cs, "run_command", map[string]any{"sandbox_id": testSbxID, "command": "npm run dev", "background": true}), &out)
	if out.CommandID != 7 || out.State != "running" || !out.Background || out.PID != 4242 {
		t.Fatalf("background: %+v", out)
	}
	var body map[string]any
	_ = json.Unmarshal(calls()[len(calls())-1].body, &body)
	if body["background"] != true || body["command"] != "npm run dev" {
		t.Fatalf("exec body: %v", body)
	}
	if _, has := body["waitSeconds"]; has {
		t.Errorf("a background exec sent waitSeconds: %v", body)
	}
	if _, has := body["timeoutSeconds"]; has {
		t.Errorf("a background exec with no timeout sent one: %v", body)
	}

	// A background command may run longer than a foreground one.
	decodeOut(t, callTool(t, cs, "run_command", map[string]any{"sandbox_id": testSbxID, "command": "x", "background": true, "timeout_seconds": 3600}), &out)
	body = nil
	_ = json.Unmarshal(calls()[len(calls())-1].body, &body)
	if body["timeoutSeconds"] != float64(3600) {
		t.Errorf("background timeout: %v", body)
	}
	before := len(calls())
	for _, bad := range []map[string]any{
		{"sandbox_id": testSbxID, "command": "x", "timeout_seconds": 3600},
		{"sandbox_id": testSbxID, "command": "x", "background": true, "timeout_seconds": 86401},
	} {
		if res := callTool(t, cs, "run_command", bad); !res.IsError {
			t.Errorf("%v accepted", bad)
		}
	}
	if len(calls()) != before {
		t.Error("an out-of-range timeout reached the API")
	}

	old = true
	res := callTool(t, cs, "run_command", map[string]any{"sandbox_id": testSbxID, "command": "x", "background": true})
	if !res.IsError || !strings.Contains(resultText(res), "restart_sandbox") {
		t.Errorf("old guest: %s", resultText(res))
	}
}

// fakeStreamPlatform answers the quote and serves the output stream with
// script: it gets the request and a writer that flushes each event.
func fakeStreamPlatform(t *testing.T, script func(r *http.Request, send func(string))) (*httptest.Server, func() []*http.Request) {
	t.Helper()
	var mu sync.Mutex
	var reqs []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/sandboxes/quote" {
			_, _ = w.Write([]byte(`{"size":"x64-2x","costPerMinuteUsd":0.0026}`))
			return
		}
		mu.Lock()
		reqs = append(reqs, r.Clone(context.Background()))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		script(r, func(s string) {
			_, _ = w.Write([]byte(s))
			w.(http.Flusher).Flush()
		})
	}))
	t.Cleanup(srv.Close)
	return srv, func() []*http.Request { mu.Lock(); defer mu.Unlock(); return append([]*http.Request(nil), reqs...) }
}

func chunkEvent(id, stream, data string, offset int) string {
	b, _ := json.Marshal(map[string]any{"data": data, "offset": offset})
	return fmt.Sprintf("id: %s\nevent: %s\ndata: %s\n\n", id, stream, b)
}

func TestGetCommandOutputReadsIncrementally(t *testing.T) {
	platform, reqs := fakeStreamPlatform(t, func(r *http.Request, send func(string)) {
		switch r.URL.Query().Get("after") {
		case "":
			send(": keepalive\n\n")
			send(chunkEvent("c1", "stdout", "listening on 3000\n", 0))
			send(chunkEvent("c2", "stderr", "warn: dev mode\n", 0))
			// Still running: the stream stays open until the reader leaves.
			<-r.Context().Done()
		case "c2":
			send(chunkEvent("c3", "stdout", "GET / 200\n", 18))
			send("id: c4\nevent: exit\ndata: {\"exitCode\":137,\"state\":\"done\"}\n\n")
		case "c4":
			// Nothing new: only keepalives until the reader leaves.
			send(": keepalive\n\n")
			<-r.Context().Done()
		}
	})
	cs := sessionWithToken(t, platform, sbxToken(t))

	start := time.Now()
	var out commandOutputOut
	decodeOut(t, callTool(t, cs, "get_command_output", map[string]any{"sandbox_id": testSbxID, "command_id": 7, "wait_seconds": 20}), &out)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the call waited %s with output already there", took)
	}
	if out.Stdout != "listening on 3000\n" || out.Stderr != "warn: dev mode\n" || out.Cursor != "c2" || out.Done || out.State != "running" || out.CommandID != 7 {
		t.Fatalf("first read: %+v", out)
	}
	first := reqs()[0]
	if first.URL.Path != "/api/v1/sandboxes/"+testSbxID+"/commands/7/stream" || first.Header.Get("Accept") != "text/event-stream" ||
		!strings.HasPrefix(first.Header.Get("Authorization"), "Bearer bp_") {
		t.Fatalf("stream request: %s %v", first.URL, first.Header)
	}

	cursor := out.Cursor
	out = commandOutputOut{}
	decodeOut(t, callTool(t, cs, "get_command_output", map[string]any{"sandbox_id": testSbxID, "command_id": 7, "after": cursor}), &out)
	if out.Stdout != "GET / 200\n" || !out.Done || out.ExitCode == nil || *out.ExitCode != 137 || out.State != "done" || out.Cursor != "c4" {
		t.Fatalf("second read: %+v", out)
	}

	// Nothing new: the call returns after the wait with the same cursor.
	start, out = time.Now(), commandOutputOut{}
	decodeOut(t, callTool(t, cs, "get_command_output", map[string]any{"sandbox_id": testSbxID, "command_id": 7, "after": "c4", "wait_seconds": 1}), &out)
	if took := time.Since(start); took < 900*time.Millisecond || took > 5*time.Second {
		t.Errorf("an empty read took %s, want about the wait", took)
	}
	if out.Stdout != "" || out.Done || out.Cursor != "c4" {
		t.Fatalf("empty read: %+v", out)
	}
}

func TestGetCommandOutputStopsAtTheSizeLimit(t *testing.T) {
	piece := strings.Repeat("x", 40<<10)
	platform, _ := fakeStreamPlatform(t, func(r *http.Request, send func(string)) {
		send(chunkEvent("a", "stdout", piece, 0))
		send(chunkEvent("b", "stdout", piece, len(piece)))
		<-r.Context().Done()
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out commandOutputOut
	decodeOut(t, callTool(t, cs, "get_command_output", map[string]any{"sandbox_id": testSbxID, "command_id": 1}), &out)
	// The second piece does not fit: it is left for the next call.
	if len(out.Stdout) != len(piece) || out.Cursor != "a" || !out.More || out.OutputTruncated {
		t.Fatalf("size limit: %d bytes, cursor %q, more %v, truncated %v", len(out.Stdout), out.Cursor, out.More, out.OutputTruncated)
	}
}

func TestGetCommandOutputErrorsAndArguments(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 404, `{"error":"command not found"}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	res := callTool(t, cs, "get_command_output", map[string]any{"sandbox_id": testSbxID, "command_id": 9})
	if !res.IsError || !strings.Contains(resultText(res), "command not found") {
		t.Errorf("404: %s", resultText(res))
	}
	before := len(calls())
	for _, bad := range []map[string]any{
		{"sandbox_id": testSbxID, "command_id": 9, "wait_seconds": 26},
		{"sandbox_id": testSbxID, "command_id": 9, "wait_seconds": -1},
		{"sandbox_id": testSbxID, "command_id": 0},
		{"sandbox_id": testSbxID, "command_id": 9, "after": "a b"},
		{"sandbox_id": testSbxID, "command_id": 9, "after": strings.Repeat("a", 600)},
		{"sandbox_id": "../x", "command_id": 9},
	} {
		if res := callTool(t, cs, "get_command_output", bad); !res.IsError {
			t.Errorf("%v accepted", bad)
		}
	}
	if len(calls()) != before {
		t.Error("a bad argument reached the API")
	}
}

func TestKillCommand(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 202, `{"id":7,"state":"done","exitCode":143,"signal":"TERM","background":true}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out commandOut
	decodeOut(t, callTool(t, cs, "kill_command", map[string]any{"sandbox_id": testSbxID, "command_id": 7, "signal": "TERM"}), &out)
	if out.State != "done" || out.ExitCode == nil || *out.ExitCode != 143 || out.Signal != "TERM" {
		t.Fatalf("kill: %+v", out)
	}
	c := calls()[len(calls())-1]
	var body map[string]any
	_ = json.Unmarshal(c.body, &body)
	if c.method != "POST" || c.path != "/api/v1/sandboxes/"+testSbxID+"/commands/7/kill" || body["signal"] != "TERM" {
		t.Fatalf("kill call: %+v %v", c, body)
	}
	decodeOut(t, callTool(t, cs, "kill_command", map[string]any{"sandbox_id": testSbxID, "command_id": 7}), &out)
	body = nil
	_ = json.Unmarshal(calls()[len(calls())-1].body, &body)
	if body["signal"] != "KILL" {
		t.Errorf("default signal: %v", body)
	}

	h := killCommand(NewClient(platform.URL, sbxToken(t)))
	if _, _, err := h(context.Background(), nil, killCommandInput{SandboxID: testSbxID, CommandID: 7, Signal: "sigint"}); err != nil {
		t.Errorf("sigint: %v", err)
	}
	if body = nil; json.Unmarshal(calls()[len(calls())-1].body, &body) != nil || body["signal"] != "INT" {
		t.Errorf("sigint sent as %v", body)
	}
	before := len(calls())
	if _, _, err := h(context.Background(), nil, killCommandInput{SandboxID: testSbxID, CommandID: 7, Signal: "STOP"}); err == nil {
		t.Error("STOP accepted")
	}
	if len(calls()) != before {
		t.Error("an unknown signal reached the API")
	}
}

func TestListProcesses(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 200, `{"commands":[{"id":9,"state":"running","background":true,"pid":31,"command":"npm run dev","createdAt":"2026-12-14T10:00:00Z","stdout":"should not be here"}]}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out listProcessesOutput
	decodeOut(t, callTool(t, cs, "list_processes", map[string]any{"sandbox_id": testSbxID}), &out)
	if len(out.Commands) != 1 || out.Commands[0].CommandID != 9 || out.Commands[0].PID != 31 || out.Commands[0].Command != "npm run dev" ||
		out.Commands[0].State != "running" || out.Commands[0].Stdout != "" {
		t.Fatalf("list: %+v", out)
	}
	c := calls()[len(calls())-1]
	if c.method != "GET" || c.path != "/api/v1/sandboxes/"+testSbxID+"/commands" || c.query != "state=running" {
		t.Fatalf("list call: %+v", c)
	}
	decodeOut(t, callTool(t, cs, "list_processes", map[string]any{"sandbox_id": testSbxID, "all": true}), &out)
	if c := calls()[len(calls())-1]; c.query != "" {
		t.Errorf("all: query %q", c.query)
	}
}

func TestRestartSandbox(t *testing.T) {
	paused := false
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		if paused {
			return 409, `{"error":"sandbox is paused","reason":"paused"}`
		}
		return 202, `{"id":"` + testSbxID + `","state":"resuming"}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out sandboxOut
	decodeOut(t, callTool(t, cs, "restart_sandbox", map[string]any{"sandbox_id": testSbxID}), &out)
	if out.State != "resuming" {
		t.Fatalf("restart: %+v", out)
	}
	if c := calls()[len(calls())-1]; c.method != "POST" || c.path != "/api/v1/sandboxes/"+testSbxID+"/restart" {
		t.Fatalf("restart call: %+v", c)
	}
	paused = true
	res := callTool(t, cs, "restart_sandbox", map[string]any{"sandbox_id": testSbxID})
	if !res.IsError || !strings.Contains(resultText(res), "resume_sandbox") {
		t.Errorf("paused: %s", resultText(res))
	}
}

func TestListSandboxSizes(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 200, `{"sizes":[{"name":"x64-1x","arch":"x64","vcpus":1,"memoryMiB":2048,"diskGiB":20,"costPerMinuteUsd":0.0013,"costPerHourUsd":0.078,"costPerVcpuMinuteUsd":0.0013},` +
			`{"name":"x64-2x","arch":"x64","vcpus":2,"memoryMiB":4096,"diskGiB":20,"costPerMinuteUsd":0.0026,"costPerHourUsd":0.156,"costPerVcpuMinuteUsd":0.0013,"default":true}],"default":"x64-2x"}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out listSandboxSizesOutput
	decodeOut(t, callTool(t, cs, "list_sandbox_sizes", map[string]any{"region": "eu-central-1"}), &out)
	if len(out.Sizes) != 2 || out.Default != "x64-2x" || !out.Sizes[1].Default || out.Sizes[1].MemoryMiB != 4096 ||
		out.Sizes[0].CostPerHourUSD != 0.078 || out.Sizes[0].DiskGiB != 20 {
		t.Fatalf("sizes: %+v", out)
	}
	if c := calls()[len(calls())-1]; c.path != "/api/v1/sandboxes/sizes" || c.query != "region=eu-central-1" {
		t.Fatalf("sizes call: %+v", c)
	}
	decodeOut(t, callTool(t, cs, "list_sandbox_sizes", nil), &out)
	if c := calls()[len(calls())-1]; c.query != "" {
		t.Errorf("no region: query %q", c.query)
	}
	if res := callTool(t, cs, "list_sandbox_sizes", map[string]any{"region": "../x"}); !res.IsError {
		t.Error("a bad region was accepted")
	}
}
