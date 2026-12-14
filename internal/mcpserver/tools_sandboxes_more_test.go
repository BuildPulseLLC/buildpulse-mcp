package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	testSnapID   = "0b2c3d4e-0000-8002-8000-123456789abc"
	testOAuthTok = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// probeServer answers only the visibility probe, with status and body, and
// counts the calls.
func probeServer(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/sandboxes/quote" {
			n.Add(1)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

const quoteOK = `{"size":"x64-2x","costPerMinuteUsd":0.0026,"costPerHourUsd":0.156}`

func jsonBody(t *testing.T, c sbxCall) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(c.body, &body); err != nil {
		t.Fatalf("%s %s: body is not JSON: %q", c.method, c.path, c.body)
	}
	return body
}

func lastCall(calls func() []sbxCall) sbxCall {
	all := calls()
	return all[len(all)-1]
}

// --- the gate -----------------------------------------------------------------------

// Anything but a priced 200 on the probe hides the tools: the org is not
// listed (404), the token has no sandbox scope (403), the API is failing
// (500, or a 200 that names no price). It fails closed.
func TestSandboxToolsHiddenUnlessTheOrganizationHasSandboxes(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"org not in the beta", 404, `{"error":"not found"}`},
		{"token without the scope", 403, `{"error":"no","reason":"scope_required:sandbox:write"}`},
		{"token not known", 401, `{"error":"unauthorized"}`},
		{"api failing", 500, `oops`},
		{"a 200 with no price", 200, `{}`},
		{"a 200 that is not JSON", 200, `<html>`},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			platform, probes := probeServer(t, tc.status, tc.body)
			token := "bp_" + strings.Repeat(fmt.Sprint(i), 64)
			tools := toolNames(t, sessionWithToken(t, platform, token))
			if len(tools) != baseTools {
				t.Fatalf("%d tools, want the %d read-only ones", len(tools), baseTools)
			}
			for _, n := range sandboxToolNames {
				if _, listed := tools[n]; listed {
					t.Errorf("%s is listed", n)
				}
			}
			if probes.Load() != 1 {
				t.Errorf("%d probes, want 1", probes.Load())
			}
		})
	}
}

// A tool that is not listed is not registered: calling it anyway reaches no
// handler and no API.
func TestHiddenSandboxToolsCannotBeCalled(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 404, nil)
	cs := sessionWithToken(t, platform, sbxToken(t))
	before := len(calls())
	for _, name := range sandboxToolNames {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name,
			Arguments: map[string]any{"sandbox_id": testSbxID, "snapshot_id": testSnapID, "command": "id", "port": 80, "path": "/x", "content": "x"}})
		if err == nil && !res.IsError {
			t.Errorf("%s ran for an organization without sandboxes", name)
		}
	}
	if got := calls()[before:]; len(got) != 0 {
		t.Errorf("hidden tools reached the API: %+v", got)
	}
}

// SandboxToolsOff: nobody is offered the tools, and nobody is asked about.
func TestSandboxToolsOffSwitch(t *testing.T) {
	platform, probes := probeServer(t, 200, quoteOK)
	for _, token := range []string{sbxToken(t), testOAuthTok} {
		cs := sessionWithOptions(t, platform, token, Options{SandboxToolsOff: true, SandboxToolsForOAuthSessions: true})
		if n := len(toolNames(t, cs)); n != baseTools {
			t.Errorf("switch off: %d tools, want %d", n, baseTools)
		}
	}
	if probes.Load() != 0 {
		t.Errorf("switch off: %d probes, want 0", probes.Load())
	}
}

// An OAuth session (any token that is not a bp_ API token) gets the read-only
// list by default and is never asked about, whatever platform-api would say.
// With SandboxToolsForOAuthSessions it is asked, and platform-api decides.
func TestOAuthSessionsGetSandboxToolsOnlyBehindTheSwitch(t *testing.T) {
	yes, yesProbes := probeServer(t, 200, quoteOK)
	if n := len(toolNames(t, sessionWithToken(t, yes, testOAuthTok))); n != baseTools {
		t.Fatalf("default: an OAuth session got %d tools, want %d", n, baseTools)
	}
	if yesProbes.Load() != 0 {
		t.Fatalf("default: an OAuth session was probed %d times", yesProbes.Load())
	}

	// The sandbox API refuses everything but a bp_ token today (401).
	no, noProbes := probeServer(t, 401, `{"error":"unauthorized"}`)
	opts := Options{SandboxToolsForOAuthSessions: true}
	refused := strings.Repeat("b", 40)
	if n := len(toolNames(t, sessionWithOptions(t, no, refused, opts))); n != baseTools {
		t.Errorf("switch on, API refuses: %d tools, want %d", n, baseTools)
	}
	if noProbes.Load() != 1 {
		t.Errorf("switch on: %d probes, want 1", noProbes.Load())
	}

	accepted := strings.Repeat("c", 40)
	if n := len(toolNames(t, sessionWithOptions(t, yes, accepted, opts))); n != baseTools+len(sandboxToolNames) {
		t.Errorf("switch on, API accepts: %d tools, want %d", n, baseTools+len(sandboxToolNames))
	}
}

// The probe's answer is cached per token: a hidden answer for a minute, a
// visible one for five, and one token's answer is never another's.
func TestSandboxVisibilityIsCachedPerToken(t *testing.T) {
	platform, probes := probeServer(t, 200, quoteOK)
	a, b := "bp_"+strings.Repeat("7", 64), "bp_"+strings.Repeat("8", 64)
	for i := 0; i < 3; i++ {
		if !NewClient(platform.URL, a).SandboxesVisible(context.Background(), Options{}) {
			t.Fatal("a: not visible")
		}
	}
	if probes.Load() != 1 {
		t.Fatalf("%d probes for one token, want 1", probes.Load())
	}
	NewClient(platform.URL, b).SandboxesVisible(context.Background(), Options{})
	if probes.Load() != 2 {
		t.Fatalf("a second token did not get its own probe (%d)", probes.Load())
	}
	now := time.Now()
	sandboxVisibilityPut("expired", visibility{ok: true, expires: now.Add(-time.Second)}, now)
	if ok, hit := sandboxVisibilityGet("expired", now); ok || hit {
		t.Error("an expired answer was served")
	}
}

// The cache never grows past its bound: expired answers go first, and a cache
// full of live answers starts over.
func TestSandboxVisibilityCacheIsBounded(t *testing.T) {
	sandboxVisibility.Lock()
	saved := sandboxVisibility.m
	sandboxVisibility.m = map[string]visibility{}
	sandboxVisibility.Unlock()
	t.Cleanup(func() {
		sandboxVisibility.Lock()
		sandboxVisibility.m = saved
		sandboxVisibility.Unlock()
	})
	now := time.Now()
	for i := 0; i < sandboxVisibilityMaxEntries; i++ {
		exp := now.Add(time.Minute)
		if i%2 == 0 {
			exp = now.Add(-time.Minute)
		}
		sandboxVisibilityPut(fmt.Sprint(i), visibility{ok: true, expires: exp}, now)
	}
	sandboxVisibilityPut("one-more", visibility{ok: true, expires: now.Add(time.Minute)}, now)
	if n := len(sandboxVisibility.m); n != sandboxVisibilityMaxEntries/2+1 {
		t.Fatalf("after pruning: %d entries, want %d", n, sandboxVisibilityMaxEntries/2+1)
	}
	for i := 0; len(sandboxVisibility.m) < sandboxVisibilityMaxEntries; i++ {
		sandboxVisibilityPut(fmt.Sprint("live-", i), visibility{ok: true, expires: now.Add(time.Minute)}, now)
	}
	sandboxVisibilityPut("overflow", visibility{ok: true, expires: now.Add(time.Minute)}, now)
	if n := len(sandboxVisibility.m); n != 1 {
		t.Fatalf("a full cache of live answers: %d entries after one more, want 1", n)
	}
}

// --- regions ------------------------------------------------------------------------

func TestListSandboxRegions(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		return 200, `{"regions":[{"name":"us-west-2","label":"US West (Oregon)","available":true,"default":true},` +
			`{"name":"eu-central-1","label":"Europe (Frankfurt)","available":true,"apiUrl":"https://example.invalid"},` +
			`{"name":"ap-south-1","label":"Asia Pacific (Mumbai)","available":false}]}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var out listSandboxRegionsOutput
	res := callTool(t, cs, "list_sandbox_regions", nil)
	decodeOut(t, res, &out)
	if c := lastCall(calls); c.method != "GET" || c.path != "/api/v1/sandboxes/regions" {
		t.Fatalf("call: %+v", c)
	}
	if len(out.Regions) != 3 || !out.Regions[0].Default || !out.Regions[1].Available || out.Regions[1].Default || out.Regions[2].Available {
		t.Fatalf("regions: %+v", out.Regions)
	}
	if strings.Contains(resultText(res), "example.invalid") {
		t.Error("a region's own API URL was handed to the model")
	}
}

// The region goes to the API only when the caller names one; without it the
// API picks the organization's default. A name that cannot be a region never
// leaves the server.
func TestCreateSandboxRegion(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		body := map[string]any{}
		_ = json.Unmarshal(c.body, &body)
		if body["region"] == "ap-south-1" {
			return 400, `{"error":"region \"ap-south-1\" is not available; GET /api/v1/sandboxes/regions lists them","reason":"region_unavailable"}`
		}
		region, _ := body["region"].(string)
		if region == "" {
			region = "us-west-2"
		}
		return 201, `{"id":"` + testSbxID + `","state":"ready","region":"` + region + `"}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))

	var out sandboxOut
	decodeOut(t, callTool(t, cs, "create_sandbox", nil), &out)
	if _, sent := jsonBody(t, lastCall(calls))["region"]; sent || out.Region != "us-west-2" {
		t.Fatalf("no region asked: sent=%v out=%+v", sent, out)
	}
	for _, region := range []string{"us-west-2", "us-east-1", "eu-central-1"} {
		decodeOut(t, callTool(t, cs, "create_sandbox", map[string]any{"region": region}), &out)
		if got := jsonBody(t, lastCall(calls))["region"]; got != region || out.Region != region {
			t.Fatalf("region %s: sent %v, out %+v", region, got, out)
		}
	}

	res := callTool(t, cs, "create_sandbox", map[string]any{"region": "ap-south-1"})
	if !res.IsError || !strings.Contains(resultText(res), "list_sandbox_regions") {
		t.Fatalf("an unavailable region: %s", resultText(res))
	}

	before := len(calls())
	for _, bad := range []string{"US-WEST-2", "oregon", "us-west-2/../x", "us west 2", "us-west-2?x=1"} {
		if res := callTool(t, cs, "create_sandbox", map[string]any{"region": bad}); !res.IsError {
			t.Errorf("region %q accepted", bad)
		}
	}
	if len(calls()) != before {
		t.Error("a malformed region reached the API")
	}
}

// --- snapshots ----------------------------------------------------------------------

// memory is passed through as the caller chose it and left out otherwise (the
// API then captures disk and memory); the answer always says which kind it is.
func TestCreateSnapshotWithAndWithoutMemory(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name       string
		arg        *bool
		wantSent   any // nil: the field is absent
		answer     string
		wantMemory bool
	}{
		{"default", nil, nil, ``, true},
		{"memory true", &yes, true, `,"memory":true`, true},
		{"memory false", &no, false, `,"memory":false`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
				return 201, `{"id":"` + testSnapID + `","state":"ready","region":"us-east-1","sourceSandboxId":"` + testSbxID +
					`","size":"x64-2x","bytes":1048576,"expiresAt":"2027-01-08T00:00:00Z","sourcePausedMs":900` + tc.answer + `}`
			})
			cs := sessionWithToken(t, platform, sbxToken(t))
			args := map[string]any{"sandbox_id": testSbxID, "name": "deps", "ttl_hours": 48}
			if tc.arg != nil {
				args["memory"] = *tc.arg
			}
			var out snapshotOut
			decodeOut(t, callTool(t, cs, "create_snapshot", args), &out)
			c := lastCall(calls)
			body := jsonBody(t, c)
			if c.method != "POST" || c.path != "/api/v1/sandboxes/"+testSbxID+"/snapshots" {
				t.Fatalf("call: %s %s", c.method, c.path)
			}
			if got, sent := body["memory"]; (tc.wantSent == nil) == sent || (sent && got != tc.wantSent) {
				t.Errorf("memory on the wire: %v (sent %v), want %v", got, sent, tc.wantSent)
			}
			if body["name"] != "deps" || body["ttlSeconds"] != float64(48*3600) || body["waitSeconds"] != float64(45) {
				t.Errorf("body: %v", body)
			}
			if out.ID != testSnapID || out.Memory != tc.wantMemory || out.Region != "us-east-1" || out.Bytes != 1048576 ||
				out.SourceSandboxID != testSbxID || out.ExpiresAt == "" || out.SourcePausedMs != 900 {
				t.Errorf("out: %+v", out)
			}
		})
	}
}

func TestCreateSnapshotRefusesBadInputBeforeTheAPI(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, nil)
	cs := sessionWithToken(t, platform, sbxToken(t))
	before := len(calls())
	for _, bad := range []map[string]any{
		{"sandbox_id": "nope"},
		{"sandbox_id": testSbxID, "ttl_hours": -1},
		{"sandbox_id": testSbxID, "ttl_hours": 2161},
		{"sandbox_id": testSbxID, "name": strings.Repeat("n", 65)},
	} {
		if res := callTool(t, cs, "create_snapshot", bad); !res.IsError {
			t.Errorf("%v accepted", bad)
		}
	}
	if len(calls()) != before {
		t.Error("bad input reached the API")
	}
}

func TestListGetAndDeleteSnapshot(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		switch {
		case c.method == "GET" && c.path == "/api/v1/snapshots":
			return 200, `{"snapshots":[{"id":"` + testSnapID + `","state":"ready","memory":false,"bytes":5},{"id":"0c2c3d4e-0000-8001-8000-123456789abc","state":"creating"}],` +
				`"totalBytes":5,"limits":{"maxSnapshots":10,"maxTotalBytes":21474836480,"maxSnapshotBytes":8589934592,"gbHoursThisMonth":1.5},"unavailableRegions":["eu-central-1"]}`
		case c.method == "GET":
			return 200, `{"id":"` + testSnapID + `","state":"ready","memory":true,"readyAt":"2026-12-09T10:00:00Z"}`
		case c.method == "DELETE":
			return 200, `{"id":"` + testSnapID + `","state":"deleted"}`
		}
		return 500, `{}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))

	var l listSnapshotsOutput
	decodeOut(t, callTool(t, cs, "list_snapshots", nil), &l)
	if c := lastCall(calls); c.path != "/api/v1/snapshots" || c.query != "" {
		t.Fatalf("list call: %+v", c)
	}
	if len(l.Snapshots) != 2 || l.Snapshots[0].Memory || !l.Snapshots[1].Memory || l.TotalBytes != 5 || l.Limits == nil ||
		l.Limits.MaxSnapshots != 10 || l.Limits.MaxSnapshotBytes != 8589934592 || l.Limits.GBHoursThisMonth != 1.5 ||
		len(l.UnavailableRegions) != 1 || l.UnavailableRegions[0] != "eu-central-1" {
		t.Fatalf("list: %+v limits %+v", l, l.Limits)
	}
	decodeOut(t, callTool(t, cs, "list_snapshots", map[string]any{"sandbox_id": testSbxID}), &l)
	if c := lastCall(calls); c.query != "sandboxId="+testSbxID {
		t.Fatalf("list of one sandbox: query %q", c.query)
	}

	var s snapshotOut
	decodeOut(t, callTool(t, cs, "get_snapshot", map[string]any{"snapshot_id": testSnapID}), &s)
	if c := lastCall(calls); c.method != "GET" || c.path != "/api/v1/snapshots/"+testSnapID || c.query != "timeout=45&waitFor=ready" {
		t.Fatalf("get call: %+v", c)
	}
	if s.State != "ready" || !s.Memory || s.ReadyAt == "" {
		t.Fatalf("get: %+v", s)
	}

	decodeOut(t, callTool(t, cs, "delete_snapshot", map[string]any{"snapshot_id": testSnapID}), &s)
	if c := lastCall(calls); c.method != "DELETE" || c.path != "/api/v1/snapshots/"+testSnapID || s.State != "deleted" {
		t.Fatalf("delete: %+v %+v", c, s)
	}

	before := len(calls())
	for _, tool := range []string{"get_snapshot", "delete_snapshot"} {
		if res := callTool(t, cs, tool, map[string]any{"snapshot_id": "../sandboxes"}); !res.IsError {
			t.Errorf("%s took a bad snapshot id", tool)
		}
	}
	if res := callTool(t, cs, "list_snapshots", map[string]any{"sandbox_id": "x"}); !res.IsError {
		t.Error("list_snapshots took a bad sandbox id")
	}
	if len(calls()) != before {
		t.Error("a bad id reached the API")
	}
}

// A sandbox started from a snapshot is the same create whether the snapshot
// holds memory or not: the snapshot id goes on the wire, the chat defaults
// still apply, and no region is sent (it is the snapshot's).
func TestCreateSandboxFromSnapshot(t *testing.T) {
	for _, memory := range []bool{true, false} {
		t.Run(fmt.Sprintf("memory %v", memory), func(t *testing.T) {
			platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
				if strings.HasSuffix(c.path, "/snapshots") {
					return 201, fmt.Sprintf(`{"id":%q,"state":"ready","region":"eu-central-1","memory":%v}`, testSnapID, memory)
				}
				return 201, `{"id":"` + testSbxID + `","state":"ready","region":"eu-central-1","maxCostUsd":0.25}`
			})
			cs := sessionWithToken(t, platform, sbxToken(t))
			var snap snapshotOut
			decodeOut(t, callTool(t, cs, "create_snapshot", map[string]any{"sandbox_id": testSbxID, "memory": memory}), &snap)
			if snap.Memory != memory {
				t.Fatalf("snapshot memory = %v, want %v", snap.Memory, memory)
			}
			var out sandboxOut
			decodeOut(t, callTool(t, cs, "create_sandbox", map[string]any{"snapshot_id": snap.ID}), &out)
			c := lastCall(calls)
			body := jsonBody(t, c)
			if c.method != "POST" || c.path != "/api/v1/sandboxes" || c.idem == "" || body["snapshotId"] != testSnapID {
				t.Fatalf("create call: %+v %v", c, body)
			}
			if _, sent := body["region"]; sent {
				t.Error("a region was sent with a snapshot")
			}
			if _, sent := body["memory"]; sent {
				t.Error("memory is the snapshot's, not the create's")
			}
			if body["timeoutSeconds"] != float64(3600) || body["maxCostUsd"] != 0.25 {
				t.Errorf("the chat defaults were dropped: %v", body)
			}
			if out.ID != testSbxID || out.Region != "eu-central-1" {
				t.Errorf("out: %+v", out)
			}
		})
	}
}

func TestCreateSandboxFromSnapshotErrors(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		body := map[string]any{}
		_ = json.Unmarshal(c.body, &body)
		if body["region"] != nil {
			return 400, `{"error":"snapshotId names no snapshot in that region","reason":"snapshot_in_other_region"}`
		}
		return 409, `{"error":"snapshot is not ready","reason":"snapshot_not_ready"}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	res := callTool(t, cs, "create_sandbox", map[string]any{"snapshot_id": testSnapID, "region": "us-east-1"})
	if !res.IsError || !strings.Contains(resultText(res), "leave region out") {
		t.Errorf("other region: %s", resultText(res))
	}
	res = callTool(t, cs, "create_sandbox", map[string]any{"snapshot_id": testSnapID})
	if !res.IsError || !strings.Contains(resultText(res), "get_snapshot") || strings.Contains(resultText(res), "resume_sandbox") {
		t.Errorf("not ready: %s", resultText(res))
	}
	before := len(calls())
	if res := callTool(t, cs, "create_sandbox", map[string]any{"snapshot_id": "latest"}); !res.IsError {
		t.Error("a bad snapshot id was accepted")
	}
	if len(calls()) != before {
		t.Error("a bad snapshot id reached the API")
	}
}

// --- preview URLs -------------------------------------------------------------------

func TestCreatePreviewURL(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		body := map[string]any{}
		_ = json.Unmarshal(c.body, &body)
		if body["public"] == true {
			return 201, `{"id":"public","sandboxId":"` + testSbxID + `","port":8080,"public":true,"url":"https://8080-abc.example.test/","host":"8080-abc.example.test","expiresAt":"2026-12-09T11:00:00Z"}`
		}
		return 201, `{"id":"abcdefgh234567ab","sandboxId":"` + testSbxID + `","port":3000,"public":false,"url":"https://3000-abc.example.test/?bp_preview=tok","host":"3000-abc.example.test","token":"tok","expiresAt":"2026-12-10T10:00:00Z","createdAt":"2026-12-09T10:00:00Z"}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))

	var out previewURLOut
	decodeOut(t, callTool(t, cs, "create_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 3000}), &out)
	c := lastCall(calls)
	body := jsonBody(t, c)
	if c.method != "POST" || c.path != "/api/v1/sandboxes/"+testSbxID+"/ports/3000/url" || body["public"] != false {
		t.Fatalf("signed: %+v %v", c, body)
	}
	if _, sent := body["ttlSeconds"]; sent {
		t.Error("a lifetime was sent without being asked for")
	}
	if out.ID != "abcdefgh234567ab" || out.Public || out.Token != "tok" || !strings.Contains(out.URL, "bp_preview=tok") || out.Port != 3000 || out.ExpiresAt == "" {
		t.Fatalf("signed out: %+v", out)
	}

	out = previewURLOut{}
	decodeOut(t, callTool(t, cs, "create_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 8080, "public": true, "confirm_public": true, "ttl_minutes": 60}), &out)
	c = lastCall(calls)
	body = jsonBody(t, c)
	if c.path != "/api/v1/sandboxes/"+testSbxID+"/ports/8080/url" || body["public"] != true || body["ttlSeconds"] != float64(3600) {
		t.Fatalf("public: %+v %v", c, body)
	}
	if out.ID != "public" || !out.Public || out.Token != "" {
		t.Fatalf("public out: %+v", out)
	}

	before := len(calls())
	for _, bad := range []map[string]any{
		{"sandbox_id": testSbxID, "port": 0},
		{"sandbox_id": testSbxID, "port": 65536},
		{"sandbox_id": testSbxID, "port": -1},
		{"sandbox_id": testSbxID, "port": 80, "ttl_minutes": 10081},
		{"sandbox_id": testSbxID, "port": 80, "ttl_minutes": -5},
		{"sandbox_id": "x", "port": 80},
	} {
		if res := callTool(t, cs, "create_preview_url", bad); !res.IsError {
			t.Errorf("%v accepted", bad)
		}
	}
	if len(calls()) != before {
		t.Error("bad input reached the API")
	}
}

func TestListAndRevokePreviewURLs(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		if c.method == "GET" {
			return 200, `{"urls":[{"id":"abcdefgh234567ab","port":3000,"public":false,"host":"3000-abc.example.test","expiresAt":"2026-12-10T10:00:00Z"},` +
				`{"id":"public","port":8080,"public":true,"url":"https://8080-abc.example.test/","host":"8080-abc.example.test"}]}`
		}
		if c.query == "" {
			return 200, `{"revoked":2}`
		}
		return 200, `{"revoked":1}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))

	var l listPreviewURLsOutput
	decodeOut(t, callTool(t, cs, "list_preview_urls", map[string]any{"sandbox_id": testSbxID}), &l)
	if c := lastCall(calls); c.method != "GET" || c.path != "/api/v1/sandboxes/"+testSbxID+"/urls" {
		t.Fatalf("list call: %+v", c)
	}
	if len(l.URLs) != 2 || l.URLs[0].URL != "" || l.URLs[0].Token != "" || l.URLs[1].URL == "" || !l.URLs[1].Public {
		t.Fatalf("list: %+v", l.URLs)
	}

	var r revokePreviewURLOutput
	decodeOut(t, callTool(t, cs, "revoke_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 3000, "url_id": "abcdefgh234567ab"}), &r)
	if c := lastCall(calls); c.method != "DELETE" || c.path != "/api/v1/sandboxes/"+testSbxID+"/ports/3000/url" || c.query != "id=abcdefgh234567ab" || r.Revoked != 1 {
		t.Fatalf("revoke one: %+v %+v", c, r)
	}
	decodeOut(t, callTool(t, cs, "revoke_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 8080, "url_id": "public"}), &r)
	if c := lastCall(calls); c.query != "id=public" {
		t.Fatalf("revoke the public URL: query %q", c.query)
	}
	decodeOut(t, callTool(t, cs, "revoke_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 3000}), &r)
	if c := lastCall(calls); c.query != "" || r.Revoked != 2 {
		t.Fatalf("revoke every URL on the port: %+v %+v", c, r)
	}

	before := len(calls())
	for _, bad := range []map[string]any{
		{"sandbox_id": testSbxID, "port": 3000, "url_id": "../../x"},
		{"sandbox_id": testSbxID, "port": 3000, "url_id": "ABCDEFGH234567AB"},
		{"sandbox_id": testSbxID, "port": 70000},
		{"sandbox_id": "x", "port": 3000},
	} {
		if res := callTool(t, cs, "revoke_preview_url", bad); !res.IsError {
			t.Errorf("%v accepted", bad)
		}
	}
	if res := callTool(t, cs, "list_preview_urls", map[string]any{"sandbox_id": "x"}); !res.IsError {
		t.Error("list_preview_urls took a bad sandbox id")
	}
	if len(calls()) != before {
		t.Error("bad input reached the API")
	}
}

// --- errors -------------------------------------------------------------------------

// What the API refuses comes back as a tool error that says what to do next.
func TestSandboxErrorsSayWhatToDoNext(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		tool   string
		args   map[string]any
		want   string
		not    string
	}{
		{"token lost the scope", 403, `{"error":"no","reason":"scope_required:sandbox:write"}`, "list_sandboxes", nil, "sandbox:write scope", ""},
		{"org lost access", 404, `{"error":"not found"}`, "list_sandboxes", nil, "not available to this organization", ""},
		{"sandbox gone", 404, `{"error":"sandbox not found"}`, "pause_sandbox", map[string]any{"sandbox_id": testSbxID}, "sandbox not found", "not available to this organization"},
		{"too many URLs", 429, `{"error":"limit","reason":"too_many_urls"}`, "create_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 80}, "revoke_preview_url", ""},
		{"no preview gateway", 501, `{"error":"no gateway","reason":"preview_unavailable"}`, "create_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 80}, "not available in this sandbox's region", ""},
		{"snapshot storage full", 429, `{"error":"limit","reason":"snapshot_storage_limit"}`, "create_snapshot", map[string]any{"sandbox_id": testSbxID}, "delete_snapshot", ""},
		{"snapshot under way", 409, `{"error":"busy","reason":"snapshot_in_progress"}`, "create_snapshot", map[string]any{"sandbox_id": testSbxID}, "get_snapshot", "resume_sandbox"},
		{"create rate", 429, `{"error":"at most 30 sandbox creates a minute per organization","reason":"create_rate_limited"}`, "create_sandbox", nil, "wait a few seconds", ""},
		{"no capacity", 503, `{"error":"no capacity","reason":"pool_at_max_hosts"}`, "create_sandbox", nil, "retry in a few seconds", ""},
		{"paused sandbox", 409, `{"error":"sandbox is paused","reason":"paused"}`, "create_snapshot", map[string]any{"sandbox_id": testSbxID}, "resume_sandbox", ""},
		{"monthly cap", 402, `{"error":"cap","reason":"monthly_cap_reached"}`, "create_sandbox", nil, "monthly sandbox spend cap", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			platform, _ := fakeSandboxPlatform(t, 200, func(sbxCall) (int, string) { return tc.status, tc.body })
			res := callTool(t, sessionWithToken(t, platform, sbxToken(t)), tc.tool, tc.args)
			text := resultText(res)
			if !res.IsError || !strings.Contains(text, tc.want) {
				t.Fatalf("got %q, want an error containing %q", text, tc.want)
			}
			if tc.not != "" && strings.Contains(text, tc.not) {
				t.Fatalf("got %q, which must not contain %q", text, tc.not)
			}
		})
	}
}

// The spend cap bounds are the API's floor ($0.01) and the chat ceiling ($25).
func TestSandboxSpendCapBounds(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(sbxCall) (int, string) {
		return 201, `{"id":"` + testSbxID + `","state":"ready"}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	for _, ok := range []float64{0.01, 25} {
		if res := callTool(t, cs, "create_sandbox", map[string]any{"max_cost_usd": ok}); res.IsError {
			t.Errorf("max_cost_usd %v refused: %s", ok, resultText(res))
		}
	}
	before := len(calls())
	for _, bad := range []float64{0.001, 0.009, 25.01} {
		if res := callTool(t, cs, "create_sandbox", map[string]any{"max_cost_usd": bad}); !res.IsError {
			t.Errorf("create max_cost_usd %v accepted", bad)
		}
		if res := callTool(t, cs, "resume_sandbox", map[string]any{"sandbox_id": testSbxID, "max_cost_usd": bad}); !res.IsError {
			t.Errorf("resume max_cost_usd %v accepted", bad)
		}
	}
	if len(calls()) != before {
		t.Error("an out-of-range cap reached the API")
	}
}

// Sandbox text the model reads names no stale price. The one place that names
// prices is create_sandbox's size list, which is written from the single
// price constant (sandboxPricePerVCPUMinute), so a price change is one edit;
// every other figure comes from the API (cost_per_minute_usd).
func TestSandboxToolTextNamesNoPrice(t *testing.T) {
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	tools := toolNames(t, sessionWithToken(t, platform, sbxToken(t)))
	for _, name := range sandboxToolNames {
		tl := tools[name]
		schema, _ := json.Marshal(tl.InputSchema)
		text := tl.Description + " " + string(schema)
		for _, stale := range []string{"0.004 ", "0.0028", "0.0014", "0.002 "} {
			if strings.Contains(text, stale) {
				t.Errorf("%s: the text names a stale price (%s)", name, stale)
			}
		}
		if name == "create_sandbox" {
			continue
		}
		for _, price := range []string{"0.0026", "0.0013"} {
			if strings.Contains(text, price) {
				t.Errorf("%s: the text names a price (%s)", name, price)
			}
		}
	}
	create := tools["create_sandbox"].Description
	if !strings.Contains(create, sandboxSizePriceList()) || !strings.Contains(create, "$0.0013 per vCPU-minute") {
		t.Errorf("create_sandbox does not list the sizes with their prices: %s", create)
	}
}
