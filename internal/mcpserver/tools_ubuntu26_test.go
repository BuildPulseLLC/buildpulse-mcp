package mcpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeUbuntu26Platform(t *testing.T, status int, body string) (*httptest.Server, *string) {
	t.Helper()
	var query string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/me/organizations", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"organizations":[{"id":"11111111-1111-1111-1111-111111111111","name":"Acme"}]}`))
	})
	mux.HandleFunc("/api/v1/runners/ubuntu-26-readiness", func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &query
}

const u26Report = `{"generatedAt":"2026-12-14T15:00:00Z","latestMovesOn":"2027-01-12",
 "images":{"from":"Ubuntu 24.04.5 LTS (noble)","to":"Ubuntu 26.04.1 LTS (resolute)"},
 "summary":{"reposScanned":3,"reposTotal":3,"workflowFiles":7,"affectedJobs":2,"red":1,"yellow":0,"green":1,"pinnedJobs":1,"unclearJobs":0},
 "jobs":[{"repo":"acme/api","path":".github/workflows/ci.yml","jobId":"build","jobName":"Build","line":12,"labels":["bp-ubuntu-latest-x64-2x"],"severity":"red",
   "findings":[{"rule":"apt-package-missing","severity":"red","line":18,"subject":"libicu74","what":"apt installs libicu74, which Ubuntu 26.04 does not have.","why":"Not in the Ubuntu 26.04 archive.","fix":"Install libicu78 instead, or pin the job to bp-ubuntu-24-*."}],
   "url":"https://github.com/acme/api/blob/abc/.github/workflows/ci.yml#L12"},
  {"repo":"acme/api","path":".github/workflows/ci.yml","jobId":"lint","jobName":"lint","line":30,"labels":["bp-ubuntu-latest-x64-2x"],"severity":"green","findings":[]}],
 "pinned":[{"repo":"acme/web","path":".github/workflows/e2e.yml","jobId":"e2e","jobName":"e2e","line":5,"label":"bp-ubuntu-24-x64-4x","version":"24.04"}],
 "unclear":[],"recentNotFound":[{"repo":"acme/ops","workflowName":"Deploy","jobName":"ship","label":"bp-ubuntu-latest-x64-2x"}],"unreadable":[],
 "limits":["This reads your workflow files only."],"tryIt":"Run the workflow once on a branch with bp-ubuntu-26-*.",
 "web_url":"https://buildpulse.io/organizations/o/runners/ubuntu-26"}`

func TestCheckUbuntu26Readiness_MapsTheReport(t *testing.T) {
	platform, query := fakeUbuntu26Platform(t, 200, u26Report)
	cs := newTestServerSession(t, platform)
	res := callTool(t, cs, "check_ubuntu_26_readiness", map[string]any{"repository": "acme/api", "ref": "try-26"})
	if res.IsError {
		t.Fatalf("tool error: %s", resultText(res))
	}
	if !strings.Contains(*query, "repository=acme%2Fapi") || !strings.Contains(*query, "ref=try-26") {
		t.Errorf("query = %q", *query)
	}
	var out ubuntu26Output
	if err := json.Unmarshal([]byte(resultText(res)), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.LatestMovesOn != "2027-01-12" || out.Summary.Red != 1 || len(out.Jobs) != 2 || out.Jobs[0].Severity != "red" {
		t.Errorf("out = %+v", out)
	}
	if f := out.Jobs[0].Findings[0]; f.Subject != "libicu74" || f.Line != 18 || !strings.Contains(f.Fix, "libicu78") {
		t.Errorf("finding = %+v", f)
	}
	if out.Jobs[1].Findings == nil || len(out.Pinned) != 1 || out.Pinned[0].Version != "24.04" || len(out.RecentNotFound) != 1 {
		t.Errorf("green/pinned/recent = %+v %+v %+v", out.Jobs[1], out.Pinned, out.RecentNotFound)
	}
	if out.WebURL == "" || out.TryIt == "" || len(out.Limits) != 1 {
		t.Errorf("web_url/try_it/limits missing: %+v", out)
	}
}

func TestCheckUbuntu26Readiness_RefusalsAreReadable(t *testing.T) {
	platform, _ := fakeUbuntu26Platform(t, 404, `{"error":"not_available","message":"Ubuntu 26.04 runners are not offered in this environment yet."}`)
	cs := newTestServerSession(t, platform)
	res := callTool(t, cs, "check_ubuntu_26_readiness", nil)
	if !res.IsError || !strings.Contains(resultText(res), "Ubuntu 26.04 runners are not offered") {
		t.Errorf("404: %s", resultText(res))
	}
	res = callTool(t, cs, "check_ubuntu_26_readiness", map[string]any{"ref": "main"})
	if !res.IsError || !strings.Contains(resultText(res), "ref needs repository") {
		t.Errorf("ref without repository: %s", resultText(res))
	}
}
