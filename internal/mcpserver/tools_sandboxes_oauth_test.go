package mcpserver

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// comparativeClaim is what plugin directories reject in text a model reads:
// speed, price or savings claims against other products, and the names of
// other sandbox products. TestModelFacingTextMakesNoComparativeClaims applies
// it to the read-only surface; the tests here apply it to the surface an
// OAuth session with the sandbox grant sees.
var comparativeClaim = regexp.MustCompile(`(?i)\bfaster\b|\bcheaper\b|\bhalf the cost\b|\b2x (as )?fast|\btwice as fast\b|\bbetter than\b|\bhosted (larger-)?runners?\b|\bsav(e|ed|es|ing|ings)\b|\bspeed-?up\b|github'?s? (hosted|list)|github_list_price|savings_percent|\be2b\b|\bdaytona\b|\bmodal\b`)

// oauthSandboxSession is an OAuth session (a 40-hex token, not a bp_ token)
// that holds the sandbox grant: the hosted server asks about OAuth sessions
// and the Platform API answers the quote for this one.
func oauthSandboxSession(t *testing.T, answer func(c sbxCall) (int, string)) (toolsOf func() map[string]bool, call func(name string, args map[string]any) (string, bool), calls func() []sbxCall) {
	t.Helper()
	platform, calls := fakeSandboxPlatform(t, 200, answer)
	// A distinct 40-hex token per test: the visibility cache is per process.
	sum := sha1.Sum([]byte(t.Name()))
	token := hex.EncodeToString(sum[:])
	cs := sessionWithOptions(t, platform, token, Options{SandboxToolsForOAuthSessions: true})
	toolsOf = func() map[string]bool {
		out := map[string]bool{}
		for name := range toolNames(t, cs) {
			out[name] = true
		}
		return out
	}
	call = func(name string, args map[string]any) (string, bool) {
		res := callTool(t, cs, name, args)
		return resultText(res), res.IsError
	}
	return toolsOf, call, calls
}

// Everything an OAuth session with sandboxes reads at initialize and
// tools/list (the thirteen read-only tools, the sandbox tools and the
// instructions) passes the same no-comparison rule as the read-only surface,
// and the instructions do not change: nothing about sandboxes is added to the
// text every session reads.
func TestModelFacingTextWithSandboxToolsMakesNoComparativeClaims(t *testing.T) {
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	token := strings.Repeat("e", 40)
	with := sessionWithOptions(t, platform, token, Options{SandboxToolsForOAuthSessions: true})
	tools := toolNames(t, with)
	if len(tools) != baseTools+len(sandboxToolNames) {
		t.Fatalf("%d tools listed, want %d", len(tools), baseTools+len(sandboxToolNames))
	}
	texts := map[string]string{"instructions": with.InitializeResult().Instructions}
	for name, tl := range tools {
		texts["tool "+name] = tl.Title + " " + tl.Description
		// Argument descriptions are model-facing too.
		b, err := json.Marshal(tl.InputSchema)
		if err != nil {
			t.Fatalf("%s: schema: %v", name, err)
		}
		texts["schema "+name] = string(b)
	}
	for where, text := range texts {
		if m := comparativeClaim.FindString(text); m != "" {
			t.Errorf("%s contains the comparative claim %q", where, m)
		}
	}
	// The sandbox tools' own text has no em dash. (The read-only tools'
	// descriptions predate that rule and are the text under plugin review,
	// so they are left exactly as they are.)
	for _, name := range sandboxToolNames {
		for _, where := range []string{"tool " + name, "schema " + name} {
			if strings.ContainsAny(texts[where], "—―") {
				t.Errorf("%s contains an em dash", where)
			}
		}
	}

	plain := sessionWithOptions(t, platform, strings.Repeat("f", 40), Options{})
	if with.InitializeResult().Instructions != plain.InitializeResult().Instructions {
		t.Error("the server instructions differ for a session with sandbox tools")
	}
	if strings.Contains(strings.ToLower(plain.InitializeResult().Instructions), "sandbox") {
		t.Error("the server instructions mention sandboxes")
	}
}

// The tools that start or restart billing say so where a person sees it when
// a client asks for approval (the title) and in the first words the model
// reads (the description), and carry the billing marker for clients that
// read `_meta`. The tools that stop billing are marked too; nothing else is.
func TestSandboxToolsSayWhatCostsMoney(t *testing.T) {
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	tools := toolNames(t, sessionWithToken(t, platform, sbxToken(t)))

	create := tools["create_sandbox"]
	if !strings.Contains(create.Title, "costs money") || !strings.HasPrefix(create.Description, "Costs money:") {
		t.Errorf("create_sandbox does not lead with the cost: %q / %.60q", create.Title, create.Description)
	}
	for _, want := range []string{"billed per second", "payment card", "spend cap", "delete_sandbox", "only when the user asks"} {
		if !strings.Contains(create.Description, want) {
			t.Errorf("create_sandbox description does not say %q", want)
		}
	}
	resume := tools["resume_sandbox"]
	if !strings.Contains(resume.Title, "billing restarts") || !strings.HasPrefix(resume.Description, "Costs money:") {
		t.Errorf("resume_sandbox does not lead with the cost: %q / %.60q", resume.Title, resume.Description)
	}
	if !strings.Contains(resume.Description, "only when the user agrees to spend more") {
		t.Error("resume_sandbox does not tie a higher cap to the user's agreement")
	}

	want := map[string]string{"create_sandbox": "starts", "fork_sandbox": "starts", "resume_sandbox": "restarts", "pause_sandbox": "stops", "delete_sandbox": "stops"}
	for _, name := range sandboxToolNames {
		got, _ := tools[name].Meta[SandboxBillingMetaKey].(string)
		if got != want[name] {
			t.Errorf("%s: billing marker %q, want %q", name, got, want[name])
		}
	}
	// The annotation title is the same string: some clients show one, some the other.
	fork := tools["fork_sandbox"]
	if !strings.Contains(fork.Title, "costs money") || !strings.HasPrefix(fork.Description, "Costs money:") {
		t.Errorf("fork_sandbox does not lead with the cost: %q / %.60q", fork.Title, fork.Description)
	}
	for _, name := range []string{"create_sandbox", "resume_sandbox", "fork_sandbox"} {
		if tools[name].Annotations.Title != tools[name].Title {
			t.Errorf("%s: annotation title differs from the title", name)
		}
	}
}

// Every sandbox tool's hints, written out, so a change to one is a decision:
// read-only tools only read; a tool that can remove or replace something says
// destructive (delete and revoke, and also run_command and write_file, which
// can remove or replace files inside the sandbox); the tools that reach the
// internet say open world.
func TestSandboxToolHints(t *testing.T) {
	type hints struct{ readOnly, destructive, openWorld bool }
	want := map[string]hints{
		"create_sandbox":       {false, false, true},
		"run_command":          {false, true, true},
		"get_command_result":   {true, false, false},
		"write_file":           {false, true, false},
		"read_file":            {true, false, false},
		"list_sandboxes":       {true, false, false},
		"pause_sandbox":        {false, false, false},
		"resume_sandbox":       {false, false, false},
		"delete_sandbox":       {false, true, false},
		"list_sandbox_regions": {true, false, false},
		"fork_sandbox":         {false, false, true},
		"create_snapshot":      {false, false, false},
		"list_snapshots":       {true, false, false},
		"get_snapshot":         {true, false, false},
		"delete_snapshot":      {false, true, false},
		"create_preview_url":   {false, false, true},
		"list_preview_urls":    {true, false, false},
		"revoke_preview_url":   {false, true, false},
		"get_command_output":   {true, false, false},
		"kill_command":         {false, true, false},
		"list_processes":       {true, false, false},
		"restart_sandbox":      {false, true, false},
		"list_sandbox_sizes":   {true, false, false},
	}
	if len(want) != len(sandboxToolNames) {
		t.Fatalf("%d tools in the table, %d sandbox tools", len(want), len(sandboxToolNames))
	}
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	tools := toolNames(t, sessionWithToken(t, platform, sbxToken(t)))
	for _, name := range sandboxToolNames {
		a := tools[name].Annotations
		if a == nil || a.DestructiveHint == nil || a.OpenWorldHint == nil {
			t.Errorf("%s: a hint is left to its default", name)
			continue
		}
		if got := (hints{a.ReadOnlyHint, *a.DestructiveHint, *a.OpenWorldHint}); got != want[name] {
			t.Errorf("%s: hints %+v, want %+v", name, got, want[name])
		}
		// A read-only tool cannot also be destructive or bill.
		if a.ReadOnlyHint && (*a.DestructiveHint || tools[name].Meta[SandboxBillingMetaKey] != nil) {
			t.Errorf("%s: read-only, yet destructive or billed", name)
		}
	}
}

// An OAuth session's organization is fixed by the grant, so no sandbox tool
// takes an organization argument and no sandbox call names one: a model
// cannot move a sandbox, or its bill, to another organization.
func TestSandboxToolsTakeNoOrganizationArgument(t *testing.T) {
	toolsOf, call, calls := oauthSandboxSession(t, func(c sbxCall) (int, string) {
		return 201, `{"id":"` + testSbxID + `","state":"ready","costPerMinuteUsd":0.0028,"maxCostUsd":0.25}`
	})
	if !toolsOf()["create_sandbox"] {
		t.Fatal("the session is not offered the sandbox tools")
	}
	platform, _ := fakeSandboxPlatform(t, 200, nil)
	for name, tl := range toolNames(t, sessionWithToken(t, platform, sbxToken(t))) {
		isSandbox := false
		for _, n := range sandboxToolNames {
			isSandbox = isSandbox || n == name
		}
		if !isSandbox {
			continue
		}
		b, err := json.Marshal(tl.InputSchema)
		if err != nil {
			t.Fatalf("%s: schema: %v", name, err)
		}
		if strings.Contains(string(b), "organization_id") {
			t.Errorf("%s takes an organization_id argument", name)
		}
	}
	if text, isErr := call("create_sandbox", nil); isErr {
		t.Fatalf("create_sandbox: %s", text)
	}
	if text, isErr := call("list_sandboxes", nil); isErr {
		t.Fatalf("list_sandboxes: %s", text)
	}
	for _, c := range calls() {
		if strings.Contains(c.query, "organization_id") || strings.Contains(string(c.body), "organization") {
			t.Errorf("%s %s names an organization: %q %q", c.method, c.path, c.query, c.body)
		}
	}
}

// What the platform says about the organization's account comes back as
// something a person can act on, and says plainly that nothing was charged.
func TestSandboxAccountErrorsSayWhatAPersonDoes(t *testing.T) {
	cases := []struct {
		name, body string
		status     int
		tool       string
		args       map[string]any
		want       []string
	}{
		{"no card", `{"error":"sandboxes are not available","reason":"card_required"}`, 403, "create_sandbox", nil,
			[]string{"payment card", "owner or admin", "https://buildpulse.io", "nothing was charged"}},
		{"card not charged yet", `{"error":"sandboxes are not available","reason":"card_not_proven"}`, 403, "create_sandbox", nil,
			[]string{"has not completed its first charge", "owner or admin", "nothing was charged"}},
		{"payment failed", `{"error":"sandboxes are not available","reason":"billing_hold"}`, 403, "create_sandbox", nil,
			[]string{"payment did not go through", "on hold", "owner or admin"}},
		{"not approved", `{"error":"sandboxes are not available","reason":"beta_approval_required"}`, 403, "create_sandbox", nil,
			[]string{"not been given access", "Sandboxes page"}},
		{"no billing set up", `{"error":"sandboxes are not available","reason":"no_runner_tenant"}`, 403, "create_sandbox", nil,
			[]string{"billing", "Runners page", "payment card"}},
		{"another organization", `{"error":"no","reason":"session_organization_fixed"}`, 403, "list_sandboxes", nil,
			[]string{"organization chosen when it was authorized", "connect BuildPulse again"}},
		{"cap above the session ceiling", `{"error":"no","reason":"session_max_cost_out_of_range"}`, 400, "resume_sandbox",
			map[string]any{"sandbox_id": testSbxID, "max_cost_usd": 20}, []string{"0.01 to 25"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, call, _ := oauthSandboxSession(t, func(sbxCall) (int, string) { return tc.status, tc.body })
			text, isErr := call(tc.tool, tc.args)
			if !isErr {
				t.Fatalf("no error: %s", text)
			}
			for _, want := range tc.want {
				if !strings.Contains(strings.ToLower(text), strings.ToLower(want)) {
					t.Errorf("got %q, want it to say %q", text, want)
				}
			}
			if m := comparativeClaim.FindString(text); m != "" {
				t.Errorf("error text contains %q", m)
			}
		})
	}
}

// The chat defaults hold for an OAuth session exactly as for a token: a
// create with no arguments asks for a 60 minute lifetime and a $0.25 cap.
func TestOAuthSessionCreateCarriesTheDefaults(t *testing.T) {
	_, call, calls := oauthSandboxSession(t, func(c sbxCall) (int, string) {
		return 201, `{"id":"` + testSbxID + `","state":"ready"}`
	})
	if text, isErr := call("create_sandbox", nil); isErr {
		t.Fatalf("create_sandbox: %s", text)
	}
	body := jsonBody(t, lastCall(calls))
	if body["maxCostUsd"] != sandboxDefaultMaxCostUSD || body["timeoutSeconds"] != float64(sandboxDefaultTimeoutMinutes*60) {
		t.Errorf("create body: %v", body)
	}
}
