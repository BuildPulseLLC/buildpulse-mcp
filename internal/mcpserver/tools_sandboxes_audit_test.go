package mcpserver

import (
	"bytes"
	"log"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// captureAudit swaps the audit sink for the test.
func captureAudit(t *testing.T) func() []auditEntry {
	t.Helper()
	var mu sync.Mutex
	var got []auditEntry
	saved := auditf
	auditf = func(e auditEntry) { mu.Lock(); got = append(got, e); mu.Unlock() }
	t.Cleanup(func() { auditf = saved })
	return func() []auditEntry { mu.Lock(); defer mu.Unlock(); return append([]auditEntry(nil), got...) }
}

const auditOrgID = "5b1f0c2e-1111-4222-8333-444455556666"

func auditPlatform(t *testing.T) (answer func(c sbxCall) (int, string)) {
	t.Helper()
	return func(c sbxCall) (int, string) {
		switch {
		case c.path == "/api/me/organizations":
			return 200, `{"organizations":[{"id":"` + auditOrgID + `","name":"Acme"}]}`
		case strings.HasSuffix(c.path, "/exec"):
			return 200, `{"id":7,"state":"done","exitCode":0,"stdout":"OUTPUT-MARKER"}`
		case strings.Contains(c.path, "/ports/"):
			return 201, `{"id":"abcdefgh234567ab","sandboxId":"` + testSbxID + `","port":3000,"public":false,"url":"https://3000-abc.example.test/?bp_preview=PREVIEW-TOKEN-MARKER","host":"3000-abc.example.test","token":"PREVIEW-TOKEN-MARKER"}`
		case strings.HasSuffix(c.path, "/files"):
			return 200, `{"state":"done","bytes":3}`
		}
		return 201, `{"id":"` + testSbxID + `","state":"ready"}`
	}
}

// The audit line for a sandbox tool names the organization, the credential
// (by key, never by value) and the sandbox.
func TestSandboxAuditNamesOrgTokenKeyAndSandbox(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, auditPlatform(t))
	token := sbxToken(t)
	cs := sessionWithOptions(t, platform, token, Options{AuditOrganization: true})
	entries := captureAudit(t)

	callTool(t, cs, "create_sandbox", map[string]any{})
	callTool(t, cs, "run_command", map[string]any{"sandbox_id": testSbxID, "command": "true"})
	callTool(t, cs, "list_sandboxes", map[string]any{})
	callTool(t, cs, "run_command", map[string]any{"sandbox_id": "../../etc/passwd\nforged=1", "command": "true"})

	got := entries()
	if len(got) != 4 {
		t.Fatalf("%d audit entries", len(got))
	}
	keyRe := regexp.MustCompile(`^[0-9a-f]{16}$`)
	for i, e := range got {
		if e.Org != auditOrgID {
			t.Errorf("entry %d (%s): org %q", i, e.Tool, e.Org)
		}
		if !keyRe.MatchString(e.TokenKey) || strings.Contains(token, e.TokenKey) {
			t.Errorf("entry %d (%s): token key %q", i, e.Tool, e.TokenKey)
		}
	}
	if got[0].Tool != "create_sandbox" || got[0].Sandbox != testSbxID || got[0].Status != "ok" {
		t.Errorf("create: the sandbox it made is not in the entry: %+v", got[0])
	}
	if got[1].Sandbox != testSbxID {
		t.Errorf("run_command: %+v", got[1])
	}
	if got[2].Sandbox != "" {
		t.Errorf("list_sandboxes names a sandbox: %+v", got[2])
	}
	// What a caller sends as an id is only written when it is one.
	if got[3].Sandbox != "invalid" || got[3].Status != "error" {
		t.Errorf("a made-up sandbox id was written to the audit entry: %+v", got[3])
	}
	// One organization lookup for the credential, however many calls.
	lookups := 0
	for _, c := range calls() {
		if c.path == "/api/me/organizations" {
			lookups++
		}
	}
	if lookups != 1 {
		t.Errorf("%d organization lookups for one credential, want 1", lookups)
	}
}

// Without the switch (the stdio server, and every test of the tools) no
// extra call is made and the organization stays unknown.
func TestSandboxAuditOrgLookupIsOptIn(t *testing.T) {
	platform, calls := fakeSandboxPlatform(t, 200, auditPlatform(t))
	cs := sessionWithToken(t, platform, sbxToken(t))
	entries := captureAudit(t)
	callTool(t, cs, "list_sandboxes", map[string]any{})
	if got := entries(); len(got) != 1 || got[0].Org != "" || got[0].TokenKey == "" {
		t.Fatalf("%+v", got)
	}
	for _, c := range calls() {
		if c.path == "/api/me/organizations" {
			t.Fatal("an organization lookup was made without the switch")
		}
	}
}

// Nothing secret reaches the log: not the credential, not a preview URL's
// token, not a command, not a path or what was written to it, not output.
func TestSandboxToolsLogNoSecrets(t *testing.T) {
	platform, _ := fakeSandboxPlatform(t, 200, auditPlatform(t))
	token := sbxToken(t)
	cs := sessionWithOptions(t, platform, token, Options{AuditOrganization: true})

	var buf bytes.Buffer
	saved := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(saved) })

	callTool(t, cs, "create_sandbox", map[string]any{"name": "NAME-MARKER", "network": "allowlist", "allowed_hosts": []string{"host-marker.example.com"}})
	callTool(t, cs, "run_command", map[string]any{"sandbox_id": testSbxID, "command": "echo COMMAND-MARKER", "env": map[string]string{"SECRET": "ENV-MARKER"}})
	callTool(t, cs, "write_file", map[string]any{"sandbox_id": testSbxID, "path": "/root/PATH-MARKER", "content": "CONTENT-MARKER"})
	callTool(t, cs, "create_preview_url", map[string]any{"sandbox_id": testSbxID, "port": 3000})
	callTool(t, cs, "run_command", map[string]any{"sandbox_id": "ID-MARKER", "command": "true"})

	logged := buf.String()
	if strings.Count(logged, "mcp_audit") != 5 {
		t.Fatalf("expected 5 audit lines:\n%s", logged)
	}
	for _, secret := range []string{token, token[3:], "PREVIEW-TOKEN-MARKER", "bp_preview", "COMMAND-MARKER", "ENV-MARKER",
		"PATH-MARKER", "CONTENT-MARKER", "OUTPUT-MARKER", "NAME-MARKER", "host-marker", "ID-MARKER", "Bearer"} {
		if strings.Contains(logged, secret) {
			t.Errorf("the log carries %q:\n%s", secret, logged)
		}
	}
	for _, want := range []string{`org="` + auditOrgID + `"`, `sandbox="` + testSbxID + `"`, `token_key="`, `sandbox="invalid"`} {
		if !strings.Contains(logged, want) {
			t.Errorf("the audit lines lack %s:\n%s", want, logged)
		}
	}
}

// sandboxTools must name exactly the tools registerSandboxTools registers.
func TestSandboxToolSetMatchesWhatIsRegistered(t *testing.T) {
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	with := toolNames(t, sessionWithToken(t, platform, sbxToken(t)))
	without := toolNames(t, sessionWithOptions(t, platform, sbxToken(t), Options{SandboxToolsOff: true}))
	registered := 0
	for name := range with {
		if _, base := without[name]; base {
			if sandboxTools[name] {
				t.Errorf("%s is a read-only tool and is in sandboxTools", name)
			}
			continue
		}
		registered++
		if !sandboxTools[name] {
			t.Errorf("%s is registered as a sandbox tool and is missing from sandboxTools", name)
		}
	}
	if registered != len(sandboxTools) {
		t.Errorf("%d sandbox tools registered, sandboxTools names %d", registered, len(sandboxTools))
	}
}

// Reading an id out of an input looks at that field only.
func TestInputFieldReadsOneField(t *testing.T) {
	in := writeFileInput{SandboxID: testSbxID, Path: "/x", Content: strings.Repeat("x", 1<<20)}
	if got := inputField(in, "sandbox_id"); got != testSbxID {
		t.Fatalf("got %q", got)
	}
	if got := inputField(&in, "sandbox_id"); got != testSbxID {
		t.Fatalf("pointer: got %q", got)
	}
	if got := inputField(in, "organization_id"); got != "" {
		t.Fatalf("got %q", got)
	}
	for _, v := range []any{nil, "s", 3, map[string]string{"sandbox_id": "x"}, (*writeFileInput)(nil)} {
		if got := inputField(v, "sandbox_id"); got != "" {
			t.Errorf("%T: got %q", v, got)
		}
	}
	if n := testing.AllocsPerRun(20, func() { _ = inputField(in, "sandbox_id") }); n > 4 {
		t.Errorf("%v allocations to read one id from a 1 MB input", n)
	}
}
