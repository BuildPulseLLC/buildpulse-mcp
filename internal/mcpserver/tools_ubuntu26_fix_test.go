package mcpserver

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeUbuntu26FixPlatform(t *testing.T, status int, answer string) (*httptest.Server, *map[string]any) {
	t.Helper()
	got := map[string]any{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/me/organizations", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"organizations":[{"id":"11111111-1111-1111-1111-111111111111","name":"Acme"}]}`))
	})
	mux.HandleFunc("/api/v1/runners/ubuntu-26-readiness/fix-pr", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &got
}

const u26FixPreview = `{"opened":false,"repository":"acme/api","base":"main","fingerprint":"fp1",
 "diffs":[{"path":".github/workflows/ci.yml","diff":"--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -4,1 +4,1 @@\n-    runs-on: bp-ubuntu-latest-x64-2x\n+    runs-on: bp-ubuntu-26-x64-2x"}],
 "jobs":[{"path":".github/workflows/ci.yml","jobId":"build","jobName":"build","action":"try-26","changes":["Renamed apt package libicu74 to libicu78 on line 6."]}],
 "options":[{"path":".github/workflows/ci.yml","jobId":"build","jobName":"build","severity":"red","action":"try-26","defaultAction":"try-26"}],
 "byHand":[],"permission":{"granted":true,"settingsUrl":"https://github.com/organizations/acme/settings/installations/1"},
 "web_url":"https://buildpulse.io/organizations/o/runners/ubuntu-26"}`

func TestOpenUbuntu26FixPR_IsListedOnlyWithTheSwitch(t *testing.T) {
	platform, _ := fakeUbuntu26FixPlatform(t, 200, u26FixPreview)
	if _, ok := toolNames(t, sessionWithOptions(t, platform, "tok", Options{SandboxToolsOff: true}))["open_ubuntu_26_fix_pr"]; ok {
		t.Error("listed without Ubuntu26FixTool")
	}
	tool, ok := toolNames(t, sessionWithOptions(t, platform, "tok", Options{SandboxToolsOff: true, Ubuntu26FixTool: true}))["open_ubuntu_26_fix_pr"]
	if !ok {
		t.Fatal("not listed with Ubuntu26FixTool")
	}
	if tool.Annotations == nil || tool.Annotations.ReadOnlyHint {
		t.Error("a tool that opens pull requests must not claim to be read-only")
	}
}

func TestOpenUbuntu26FixPR_PreviewsThenOpensWithTheFingerprint(t *testing.T) {
	platform, got := fakeUbuntu26FixPlatform(t, 200, u26FixPreview)
	cs := sessionWithOptions(t, platform, "tok", Options{SandboxToolsOff: true, Ubuntu26FixTool: true})
	res := callTool(t, cs, "open_ubuntu_26_fix_pr", map[string]any{
		"repository": "acme/api",
		"jobs":       []map[string]any{{"path": "*", "job_id": "*", "action": "skip"}, {"path": ".github/workflows/ci.yml", "job_id": "build", "action": "try-26"}},
	})
	if res.IsError {
		t.Fatalf("tool error: %s", resultText(res))
	}
	var out ubuntu26FixOutput
	_ = json.Unmarshal([]byte(resultText(res)), &out)
	if out.Opened || out.Fingerprint != "fp1" || len(out.Diffs) != 1 || out.Permission == nil || !out.Permission.Granted || out.Options[0].DefaultAction != "try-26" {
		t.Errorf("preview = %+v", out)
	}
	if (*got)["confirm"] != false || (*got)["repository"] != "acme/api" {
		t.Errorf("sent %v", *got)
	}
	if jobs, _ := (*got)["jobs"].([]any); len(jobs) != 2 || jobs[1].(map[string]any)["jobId"] != "build" {
		t.Errorf("jobs sent %v", (*got)["jobs"])
	}

	res = callTool(t, cs, "open_ubuntu_26_fix_pr", map[string]any{"repository": "acme/api", "confirm": true})
	if !res.IsError || !strings.Contains(resultText(res), "fingerprint") {
		t.Errorf("confirm without a fingerprint must be refused before any call: %s", resultText(res))
	}
}

func TestOpenUbuntu26FixPR_RelaysTheMissingPermission(t *testing.T) {
	platform, _ := fakeUbuntu26FixPlatform(t, 403, `{"error":"permission_required","message":"The BuildPulse GitHub App may not change workflow files in acme yet.","settingsUrl":"https://github.com/organizations/acme/settings/installations/1"}`)
	cs := sessionWithOptions(t, platform, "tok", Options{SandboxToolsOff: true, Ubuntu26FixTool: true})
	res := callTool(t, cs, "open_ubuntu_26_fix_pr", map[string]any{"repository": "acme/api", "confirm": true, "fingerprint": "fp1"})
	if !res.IsError || !strings.Contains(resultText(res), "permission_required") || !strings.Contains(resultText(res), "https://github.com/organizations/acme/settings/installations/1") {
		t.Errorf("got %s", resultText(res))
	}
}
