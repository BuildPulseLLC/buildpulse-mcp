package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	testVolID   = "0b2c3d4e-0000-4000-8000-abcdef123456"
	testVolJSON = `{"id":"` + testVolID + `","region":"us-west-2","name":"cache","sizeGb":10,"state":"attached",` +
		`"attachedTo":"` + testSbxID + `","mountPath":"/data","storedBytes":2048,"usedBytes":1024,` +
		`"createdAt":"2026-12-15T10:00:00Z","lastAttachedAt":"2026-12-15T10:01:00Z","lastCheckpointAt":"2026-12-15T10:06:00Z","lastDetach":"clean"}`
)

func TestVolumeToolsCallTheVolumeAPI(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(c sbxCall) (int, string) {
		switch {
		case c.method == "POST" && c.path == "/api/v1/volumes":
			return 201, testVolJSON
		case c.method == "GET" && c.path == "/api/v1/volumes":
			return 200, `{"volumes":[` + testVolJSON + `],"totalGb":10,"unavailableRegions":["eu-central-1"],` +
				`"limits":{"maxVolumes":10,"maxTotalGb":50,"maxVolumeGb":20,"defaultVolumeGb":10,"maxPerSandbox":4,"checkpointSeconds":300,"gbHoursThisMonth":1.5}}`
		case c.method == "DELETE":
			return 200, `{"id":"` + testVolID + `","name":"cache","state":"deleted","sizeGb":10}`
		}
		return 200, testVolJSON
	})
	cs := sessionWithToken(t, platform, sbxToken(t))

	var v volumeOut
	decodeOut(t, callTool(t, cs, "create_volume", map[string]any{"name": "cache"}), &v)
	c := lastCall(calls)
	if c.method != "POST" || c.path != "/api/v1/volumes" || string(c.body) != `{"name":"cache"}` {
		t.Fatalf("create with defaults: %+v body %s", c, c.body)
	}
	if v.ID != testVolID || v.Name != "cache" || v.SizeGb != 10 || v.State != "attached" || v.AttachedTo != testSbxID ||
		v.MountPath != "/data" || v.StoredBytes != 2048 || v.UsedBytes != 1024 || v.Region != "us-west-2" ||
		v.LastCheckpointAt == "" || v.LastAttachedAt == "" || v.LastDetach != "clean" {
		t.Fatalf("create: %+v", v)
	}
	decodeOut(t, callTool(t, cs, "create_volume", map[string]any{"name": "big", "size_gb": 20, "region": "us-east-1"}), &v)
	var sent map[string]any
	if err := json.Unmarshal(lastCall(calls).body, &sent); err != nil || sent["name"] != "big" || sent["sizeGb"] != float64(20) || sent["region"] != "us-east-1" {
		t.Fatalf("create with a size and a region: %v %v", sent, err)
	}

	var l listVolumesOutput
	decodeOut(t, callTool(t, cs, "list_volumes", nil), &l)
	if c := lastCall(calls); c.method != "GET" || c.path != "/api/v1/volumes" || c.query != "" {
		t.Fatalf("list call: %+v", c)
	}
	if len(l.Volumes) != 1 || l.TotalGb != 10 || l.Limits == nil || l.Limits.MaxVolumes != 10 || l.Limits.MaxTotalGb != 50 ||
		l.Limits.MaxVolumeGb != 20 || l.Limits.DefaultVolumeGb != 10 || l.Limits.MaxPerSandbox != 4 ||
		l.Limits.CheckpointSeconds != 300 || l.Limits.GBHoursThisMonth != 1.5 ||
		len(l.UnavailableRegions) != 1 || l.UnavailableRegions[0] != "eu-central-1" {
		t.Fatalf("list: %+v limits %+v", l, l.Limits)
	}

	// By id and by name.
	for _, ref := range []string{testVolID, "cache"} {
		decodeOut(t, callTool(t, cs, "get_volume", map[string]any{"volume": ref}), &v)
		if c := lastCall(calls); c.method != "GET" || c.path != "/api/v1/volumes/"+ref {
			t.Fatalf("get call: %+v", c)
		}
	}
	decodeOut(t, callTool(t, cs, "delete_volume", map[string]any{"volume": "cache"}), &v)
	if c := lastCall(calls); c.method != "DELETE" || c.path != "/api/v1/volumes/cache" || v.State != "deleted" {
		t.Fatalf("delete: %+v %+v", c, v)
	}
}

// What is plainly not a volume, a name, a size or a region is refused here
// and never reaches the API; nothing a caller sends chooses the path.
func TestVolumeToolsRefuseBadArguments(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(sbxCall) (int, string) { return 200, testVolJSON })
	cs := sessionWithToken(t, platform, sbxToken(t))
	before := len(calls())
	for _, tool := range []string{"get_volume", "delete_volume"} {
		for _, bad := range []string{"", ".", "..", "../sandboxes", "a/b", "a b", "a?x=1", strings.Repeat("a", 65)} {
			if res := callTool(t, cs, tool, map[string]any{"volume": bad}); !res.IsError {
				t.Errorf("%s took %q", tool, bad)
			}
		}
	}
	for _, args := range []map[string]any{
		{"name": ""}, {"name": "has space"}, {"name": ".."}, {"name": "a/b"}, {"name": testVolID},
		{"name": "ok", "size_gb": 21}, {"name": "ok", "size_gb": -1}, {"name": "ok", "region": "../x"},
	} {
		if res := callTool(t, cs, "create_volume", args); !res.IsError {
			t.Errorf("create_volume took %v", args)
		}
	}
	for _, vols := range [][]map[string]any{
		{{"volume": "../x", "mount_path": "/data"}},
		{{"volume": "cache", "mount_path": "data"}},
		{{"volume": "cache", "mount_path": "/" + strings.Repeat("d", 255)}},
		{{"volume": "cache", "mount_path": "/a"}, {"volume": "cache", "mount_path": "/b"}},
		{{"volume": "a", "mount_path": "/data"}, {"volume": "b", "mount_path": "/data"}},
		{{"volume": "a", "mount_path": "/a"}, {"volume": "b", "mount_path": "/b"}, {"volume": "c", "mount_path": "/c"},
			{"volume": "d", "mount_path": "/d"}, {"volume": "e", "mount_path": "/e"}},
	} {
		if res := callTool(t, cs, "create_sandbox", map[string]any{"volumes": vols}); !res.IsError {
			t.Errorf("create_sandbox took volumes %v", vols)
		}
	}
	if n := len(calls()); n != before {
		t.Fatalf("%d calls reached the API for bad arguments", n-before)
	}
}

// create_sandbox sends its volumes in the API's names, and the answer says
// what is mounted where.
func TestCreateSandboxMountsVolumes(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, func(sbxCall) (int, string) {
		return 201, `{"id":"` + testSbxID + `","state":"ready","volumes":[{"volumeId":"` + testVolID + `","name":"cache","mountPath":"/data"}]}`
	})
	cs := sessionWithToken(t, platform, sbxToken(t))
	var s sandboxOut
	decodeOut(t, callTool(t, cs, "create_sandbox", map[string]any{"volumes": []map[string]any{
		{"volume": "cache", "mount_path": "/data"}, {"volume": testVolID, "mount_path": "/work"}}}), &s)
	var sent struct {
		Volumes []map[string]string `json:"volumes"`
	}
	if err := json.Unmarshal(lastCall(calls).body, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.Volumes) != 2 || sent.Volumes[0]["volumeId"] != "cache" || sent.Volumes[0]["mountPath"] != "/data" ||
		sent.Volumes[1]["volumeId"] != testVolID || sent.Volumes[1]["mountPath"] != "/work" {
		t.Fatalf("sent volumes: %v", sent.Volumes)
	}
	if len(s.Volumes) != 1 || s.Volumes[0].VolumeID != testVolID || s.Volumes[0].Name != "cache" || s.Volumes[0].MountPath != "/data" {
		t.Fatalf("answer: %+v", s.Volumes)
	}

	// Without the argument nothing about volumes is sent.
	decodeOut(t, callTool(t, cs, "create_sandbox", map[string]any{}), &s)
	if strings.Contains(string(lastCall(calls).body), "volumes") {
		t.Fatalf("a create with no volumes sent: %s", lastCall(calls).body)
	}
}

// Each refusal says what to do next.
func TestVolumeRefusalsSayWhatToDo(t *testing.T) {
	mount := map[string]any{"volumes": []map[string]any{{"volume": "cache", "mount_path": "/data"}}}
	cases := []struct {
		name   string
		status int
		body   string
		tool   string
		args   map[string]any
		want   string
		not    string
	}{
		{"in use", 409, `{"error":"volume is in use","reason":"volume_in_use"}`, "create_sandbox", mount, "one sandbox at a time", "resume_sandbox"},
		{"in use on delete", 409, `{"error":"volume is in use","reason":"volume_in_use"}`, "delete_volume", map[string]any{"volume": "cache"}, "attached_to", "resume_sandbox"},
		{"not found", 404, `{"error":"volume not found","reason":"volume_not_found"}`, "get_volume", map[string]any{"volume": "cache"}, "list_volumes", "not available to this organization"},
		{"rollout switch off", 404, `{"error":"not found","reason":"volumes_not_enabled"}`, "list_volumes", nil, "Sandbox volumes are not available for this organization yet", "Agent sandboxes are not available sandboxes are not available"},
		{"bad mount path", 400, `{"error":"bad mount path","reason":"bad_mount_path"}`, "create_sandbox", mount, "/data", ""},
		{"too many", 400, `{"error":"too many","reason":"too_many_volumes"}`, "create_sandbox", mount, "at most 4", ""},
		{"two regions", 400, `{"error":"regions","reason":"wrong_region"}`, "create_sandbox", mount, "volumes' region", ""},
		{"name taken", 409, `{"error":"taken","reason":"volume_name_taken"}`, "create_volume", map[string]any{"name": "cache"}, "another name", "resume_sandbox"},
		{"ten volumes", 429, `{"error":"limit","reason":"volume_limit_10"}`, "create_volume", map[string]any{"name": "cache"}, "delete_volume", "wait a few seconds"},
		{"storage limit", 429, `{"error":"limit","reason":"volume_storage_limit"}`, "create_volume", map[string]any{"name": "cache"}, "50 GiB", "wait a few seconds"},
		{"memory snapshot", 409, `{"error":"no","reason":"snapshot_with_volume"}`, "create_snapshot", map[string]any{"sandbox_id": testSbxID}, "memory false", "resume_sandbox"},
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

// The volume descriptions carry the facts an agent needs and no price.
func TestVolumeDescriptionsStateTheFactsAndNoPrice(t *testing.T) {
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	tools := toolNames(t, sessionWithToken(t, platform, sbxToken(t)))
	desc := tools["create_volume"].Description
	for _, want := range []string{"outlives its sandbox", "same region", "One sandbox at a time", "every 5 minutes",
		"10 volumes", "50 GiB", "default 10", "at most 20", "mount up to 4"} {
		if !strings.Contains(desc, want) {
			t.Errorf("create_volume does not say %q:\n%s", want, desc)
		}
	}
	for _, name := range []string{"create_volume", "list_volumes", "get_volume", "delete_volume"} {
		if d := tools[name].Description; strings.Contains(d, "$") || strings.Contains(strings.ToLower(d), "price") {
			t.Errorf("%s states a price: %s", name, d)
		}
	}
	if d := tools["create_sandbox"].Description; !strings.Contains(d, "`volumes`") {
		t.Errorf("create_sandbox does not describe volumes:\n%s", d)
	}
	props := tools["create_sandbox"].InputSchema
	b, _ := json.Marshal(props)
	for _, want := range []string{`"volumes"`, `"volume"`, `"mount_path"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("create_sandbox's schema lacks %s", want)
		}
	}
}
