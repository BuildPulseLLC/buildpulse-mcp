package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/drivertest"

	"github.com/BuildPulseLLC/buildpulse-mcp/internal/mcpserver"
)

// The buildpulse.jobs.exec scope: asked for by the client, shown to the
// person in plain words, stored on the session as `scopes`, carried through
// refresh, and never gained by a session that was approved without it.

const (
	bothScopes   = "buildpulse.read buildpulse.jobs.exec"
	execSentence = "Run commands inside your running CI jobs, as you"
	localCB      = "http://127.0.0.1:53211/callback"
)

// insertOK is the database's answer to one accepted insert.
var insertOK = bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: 1}}

// refreshRounds is what the database answers during n refreshes: each one
// looks the user up, reads the memberships and writes the new session.
func refreshRounds(n int) []bson.D {
	var out []bson.D
	for i := 0; i < n; i++ {
		out = append(out,
			cursorOf("users", bson.D{{Key: "id", Value: "user-123"}}),
			cursorOf("memberships", bson.D{{Key: "organizationId", Value: "org-1"}}),
			insertOK)
	}
	return out
}

// sessionInserts points dbClient at a scripted database (the responses are
// handed out in order, one per command) and returns the documents written to
// mcpSessions.
func sessionInserts(t *testing.T, responses ...bson.D) func() []bson.M {
	t.Helper()
	t.Setenv("ENVIRONMENT", "development")
	var mu sync.Mutex
	var docs []bson.M
	opts := options.Client().SetMonitor(&event.CommandMonitor{
		Started: func(_ context.Context, e *event.CommandStartedEvent) {
			var cmd struct {
				Insert    string   `bson:"insert"`
				Documents []bson.M `bson:"documents"`
			}
			if e.CommandName != "insert" || bson.Unmarshal(e.Command, &cmd) != nil || cmd.Insert != "mcpSessions" {
				return
			}
			mu.Lock()
			docs = append(docs, cmd.Documents...)
			mu.Unlock()
		},
	})
	opts.Deployment = drivertest.NewMockDeployment(responses...)
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("connect to the mock deployment: %v", err)
	}
	saved := dbClient
	dbClient = client
	t.Cleanup(func() {
		dbClient = saved
		_ = client.Disconnect(context.Background())
	})
	return func() []bson.M { mu.Lock(); defer mu.Unlock(); return append([]bson.M(nil), docs...) }
}

// storedScopes reads the `scopes` field of a session document as written:
// it must be an array of strings.
func storedScopes(t *testing.T, doc bson.M) []string {
	t.Helper()
	arr, ok := doc["scopes"].(bson.A)
	if !ok {
		t.Fatalf("scopes is %T (%v), want an array", doc["scopes"], doc["scopes"])
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("scopes holds a %T, want strings", v)
		}
		out = append(out, s)
	}
	return out
}

// jobExecServer is a test server signed in through a stand-in for the
// identity provider that, like the real one, hands back a refresh token.
func jobExecServer(t *testing.T, on bool) (*oauthServer, *memoryStore) {
	t.Helper()
	s, mem := newTestServer()
	cog := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token": fakeIDToken("user-123", "user@example.com"), "refresh_token": "upstream-cognito-refresh"})
	}))
	t.Cleanup(cog.Close)
	s.cognitoDomain = cog.URL
	s.cognitoClientID = "cid"
	s.jobExec = on
	return s, mem
}

// signIn walks /authorize and the Cognito hop for a client that asks for
// scope, and returns the consent page it ends on.
func signIn(t *testing.T, s *oauthServer, clientID, verifier, scope string) string {
	t.Helper()
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {localCB},
		"response_type":         {"code"},
		"code_challenge":        {pkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
		"state":                 {"client-state"},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	w := httptest.NewRecorder()
	s.authorize(w, httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil))
	if w.Code != http.StatusFound {
		t.Fatalf("authorize: %d: %s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	cb := callbackFor(s, loc.Query().Get("state"))
	if cb.Code != http.StatusOK {
		t.Fatalf("callback: %d: %s", cb.Code, cb.Body.String())
	}
	return cb.Body.String()
}

type tokenAnswer struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// approveAndRedeem clicks "Allow access" on a consent page and redeems the
// code the client is handed.
func approveAndRedeem(t *testing.T, s *oauthServer, clientID, verifier, consentPage string) tokenAnswer {
	t.Helper()
	w := postConsent(s, consentKeyFrom(t, consentPage), "approve")
	if w.Code != http.StatusFound {
		t.Fatalf("consent: %d: %s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code on the redirect: %s", w.Header().Get("Location"))
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"client_id":     {clientID},
		"redirect_uri":  {localCB},
	}
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tw := httptest.NewRecorder()
	s.token(tw, req)
	if tw.Code != http.StatusOK {
		t.Fatalf("token: %d: %s", tw.Code, tw.Body.String())
	}
	var tok tokenAnswer
	if err := json.Unmarshal(tw.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	return tok
}

func refreshWith(t *testing.T, s *oauthServer, refreshTok string, extra url.Values) tokenAnswer {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshTok}, "client_id": {"mcp_test"}}
	for k, v := range extra {
		form[k] = v
	}
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.token(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: %d: %s", w.Code, w.Body.String())
	}
	var tok tokenAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	return tok
}

func seedRefreshWithScope(t *testing.T, s *oauthServer, mem *memoryStore, plaintext, scope string) {
	t.Helper()
	enc, err := s.crypter.Encrypt(context.Background(), "upstream-cognito-refresh")
	if err != nil {
		t.Fatal(err)
	}
	_ = mem.PutRefresh(context.Background(), &refreshToken{
		HashedToken: hashTokenB64(plaintext), ClientID: "mcp_test", Scope: scope,
		UserSubject: "user-123", UserEmail: "user@example.com", OrganizationIDs: []string{"org-1"},
		CognitoRefreshEnc: enc, Expires: time.Now().Add(time.Hour),
	})
}

func metadataScopes(t *testing.T, s *oauthServer) []string {
	t.Helper()
	w := httptest.NewRecorder()
	s.metadata(w, httptest.NewRequest("GET", wellKnownOAuth, nil))
	var doc struct {
		Scopes []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Scopes
}

// The client asks for the scope, the person sees the sentence and approves,
// and the session is written with both scopes. The refresh token carries
// them too.
func TestJobExecScopeRequestedAndApproved(t *testing.T) {
	s, mem := jobExecServer(t, true)
	clientID := registerClient(t, s, "Test agent", localCB)
	page := signIn(t, s, clientID, "verifier-exec", "openid "+bothScopes+" offline_access")

	if !strings.Contains(page, "<li><strong>"+execSentence+"</strong></li>") {
		t.Fatalf("the consent screen does not say %q:\n%s", execSentence, page)
	}
	if !strings.Contains(page, "wants to read BuildPulse data and run commands in your running CI jobs for") {
		t.Error("the consent screen's first line only speaks of reading")
	}
	for _, still := range []string{"Read your organizations and repositories", "Read test results, flaky tests, failures and coverage", "Allow access", "Cancel"} {
		if !strings.Contains(page, still) {
			t.Errorf("the consent screen lost %q", still)
		}
	}

	inserted := sessionInserts(t, insertOK)
	tok := approveAndRedeem(t, s, clientID, "verifier-exec", page)
	if tok.Scope != bothScopes {
		t.Errorf("token response scope = %q, want %q", tok.Scope, bothScopes)
	}
	docs := inserted()
	if len(docs) != 1 {
		t.Fatalf("%d session documents written, want 1", len(docs))
	}
	doc := docs[0]
	if got := storedScopes(t, doc); !reflect.DeepEqual(got, []string{"buildpulse.read", "buildpulse.jobs.exec"}) {
		t.Errorf("stored scopes = %v", got)
	}
	// The rest of the document is what it was.
	if doc["hashedToken"] != hashTokenB64(tok.AccessToken) || doc["cognitoSub"] != "user-123" || doc["cognitoEmail"] != "user@example.com" {
		t.Errorf("session document: %v", doc)
	}
	for _, field := range []string{"organizationIds", "createdAt", "expiresAt"} {
		if _, ok := doc[field]; !ok {
			t.Errorf("session document has no %s: %v", field, doc)
		}
	}
	rt, err := mem.PopRefresh(context.Background(), hashTokenB64(tok.RefreshToken))
	if err != nil || rt.Scope != bothScopes {
		t.Errorf("refresh token scope = %+v (err %v), want %q", rt, err, bothScopes)
	}
}

// A client that does not ask for the scope gets the consent screen as it
// always was and a read-only session, even with the switch on.
func TestJobExecScopeNotRequested(t *testing.T) {
	for _, asked := range []string{"", "buildpulse.read", "openid email"} {
		s, mem := jobExecServer(t, true)
		clientID := registerClient(t, s, "Test agent", localCB)
		page := signIn(t, s, clientID, "verifier-read", asked)
		if strings.Contains(page, execSentence) || strings.Contains(page, "run commands") {
			t.Fatalf("asked %q: the consent screen speaks of running commands", asked)
		}
		if !strings.Contains(page, "wants to read BuildPulse data for <strong>user@example.com</strong>.") {
			t.Errorf("asked %q: the consent screen's first line changed", asked)
		}

		inserted := sessionInserts(t, insertOK)
		tok := approveAndRedeem(t, s, clientID, "verifier-read", page)
		if tok.Scope != defaultScope {
			t.Errorf("asked %q: token response scope = %q", asked, tok.Scope)
		}
		docs := inserted()
		if len(docs) != 1 {
			t.Fatalf("asked %q: %d session documents", asked, len(docs))
		}
		if tok.RefreshToken == "" {
			t.Fatalf("asked %q: no refresh token issued", asked)
		}
		if got := storedScopes(t, docs[0]); !reflect.DeepEqual(got, []string{"buildpulse.read"}) {
			t.Errorf("asked %q: stored scopes = %v", asked, got)
		}
		if rt, err := mem.PopRefresh(context.Background(), hashTokenB64(tok.RefreshToken)); err != nil || rt.Scope != defaultScope {
			t.Errorf("asked %q: refresh token scope = %+v (err %v)", asked, rt, err)
		}
	}
}

// The person says no: nothing is issued, with or without the scope.
func TestJobExecScopeDeniedIssuesNothing(t *testing.T) {
	s, mem := jobExecServer(t, true)
	clientID := registerClient(t, s, "Test agent", localCB)
	page := signIn(t, s, clientID, "verifier-deny", bothScopes)
	inserted := sessionInserts(t, insertOK)
	w := postConsent(s, consentKeyFrom(t, page), "deny")
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" {
		t.Fatalf("deny: %s", w.Header().Get("Location"))
	}
	mem.codes.Range(func(_, _ any) bool { t.Error("a code was stored after a denial"); return false })
	if n := len(inserted()); n != 0 {
		t.Errorf("%d sessions written after a denial", n)
	}
}

// A refresh carries the session's scopes forward, unchanged, on the new
// session document and on the rotated refresh token, time after time.
func TestRefreshKeepsTheScopes(t *testing.T) {
	s, mem := jobExecServer(t, true)
	seedRefreshWithScope(t, s, mem, "refresh-exec", bothScopes)
	inserted := sessionInserts(t, refreshRounds(3)...)

	next := "refresh-exec"
	for i := 1; i <= 3; i++ {
		tok := refreshWith(t, s, next, nil)
		if tok.Scope != bothScopes {
			t.Fatalf("refresh %d: scope = %q, want %q", i, tok.Scope, bothScopes)
		}
		docs := inserted()
		if len(docs) != i {
			t.Fatalf("refresh %d: %d session documents", i, len(docs))
		}
		if got := storedScopes(t, docs[i-1]); !reflect.DeepEqual(got, []string{"buildpulse.read", "buildpulse.jobs.exec"}) {
			t.Fatalf("refresh %d: stored scopes = %v", i, got)
		}
		if docs[i-1]["hashedToken"] != hashTokenB64(tok.AccessToken) || fmt.Sprint(docs[i-1]["organizationIds"]) != "[org-1]" {
			t.Fatalf("refresh %d: the session document is not for the new token: %v", i, docs[i-1])
		}
		next = tok.RefreshToken
	}
	if rt, err := mem.PopRefresh(context.Background(), hashTokenB64(next)); err != nil || rt.Scope != bothScopes {
		t.Errorf("rotated refresh token scope = %+v (err %v)", rt, err)
	}
}

// A session approved without the scope never gains it: not by refreshing
// after the switch is turned on, and not by asking for it on the refresh.
func TestRefreshNeverAddsAScope(t *testing.T) {
	for _, stored := range []string{defaultScope, ""} { // "" is a refresh token from before scopes were recorded
		s, mem := jobExecServer(t, true)
		seedRefreshWithScope(t, s, mem, "refresh-read", stored)
		inserted := sessionInserts(t, refreshRounds(2)...)

		next := "refresh-read"
		for i, extra := range []url.Values{nil, {"scope": {bothScopes}}} {
			tok := refreshWith(t, s, next, extra)
			if tok.Scope != defaultScope {
				t.Fatalf("stored %q, refresh %d: scope = %q, want read only", stored, i+1, tok.Scope)
			}
			if got := storedScopes(t, inserted()[i]); !reflect.DeepEqual(got, []string{"buildpulse.read"}) {
				t.Fatalf("stored %q, refresh %d: stored scopes = %v", stored, i+1, got)
			}
			next = tok.RefreshToken
		}
		if rt, err := mem.PopRefresh(context.Background(), hashTokenB64(next)); err != nil || rt.Scope != defaultScope {
			t.Errorf("stored %q: rotated refresh token scope = %+v (err %v)", stored, rt, err)
		}
	}
}

// Turning the switch off takes the scope away at the next refresh, and it
// does not come back when the switch is turned on again.
func TestRefreshDropsTheScopeWhenTheSwitchIsOff(t *testing.T) {
	s, mem := jobExecServer(t, true)
	seedRefreshWithScope(t, s, mem, "refresh-exec", bothScopes)
	inserted := sessionInserts(t, refreshRounds(2)...)

	s.jobExec = false
	tok := refreshWith(t, s, "refresh-exec", nil)
	if tok.Scope != defaultScope {
		t.Fatalf("scope with the switch off = %q", tok.Scope)
	}
	if got := storedScopes(t, inserted()[0]); !reflect.DeepEqual(got, []string{"buildpulse.read"}) {
		t.Fatalf("stored scopes with the switch off = %v", got)
	}
	s.jobExec = true
	tok = refreshWith(t, s, tok.RefreshToken, nil)
	if tok.Scope != defaultScope {
		t.Errorf("the scope came back on a later refresh: %q", tok.Scope)
	}
	if got := storedScopes(t, inserted()[1]); !reflect.DeepEqual(got, []string{"buildpulse.read"}) {
		t.Errorf("stored scopes after the switch came back = %v", got)
	}
}

// With the switch off (the default) the scope does not exist: it is not
// advertised, a request for it is dropped like any unknown scope, and the
// consent screen and the session are the read-only ones.
func TestJobExecScopeIsOffByDefault(t *testing.T) {
	s, _ := newTestServer()
	if s.jobExec {
		t.Fatal("the switch is on with nothing set")
	}
	s, _ = jobExecServer(t, false)
	if got := metadataScopes(t, s); !reflect.DeepEqual(got, []string{"buildpulse.read"}) {
		t.Errorf("scopes_supported with the switch off = %v", got)
	}
	clientID := registerClient(t, s, "Test agent", localCB)
	page := signIn(t, s, clientID, "verifier-off", bothScopes)
	if strings.Contains(page, execSentence) || strings.Contains(page, "run commands") {
		t.Fatal("the consent screen offers a scope this server does not grant")
	}
	inserted := sessionInserts(t, insertOK)
	tok := approveAndRedeem(t, s, clientID, "verifier-off", page)
	if tok.Scope != defaultScope {
		t.Errorf("token response scope = %q", tok.Scope)
	}
	if got := storedScopes(t, inserted()[0]); !reflect.DeepEqual(got, []string{"buildpulse.read"}) {
		t.Errorf("stored scopes = %v", got)
	}
}

func TestJobExecSwitchFromEnv(t *testing.T) {
	for value, want := range map[string]bool{"": false, "on": true, " ON ": true, "true": false, "1": false, "yes": false, "off": false} {
		env := func(k string) string {
			if k == "MCP_JOB_EXEC_TOOL" {
				return value
			}
			return ""
		}
		if got := jobExecOn(env); got != want {
			t.Errorf("MCP_JOB_EXEC_TOOL=%q: scope switch %t, want %t", value, got, want)
		}
		if got := toolOptionsFromEnv(env); got != (mcpserver.Options{JobExecTool: want}) {
			t.Errorf("MCP_JOB_EXEC_TOOL=%q: tool options %+v", value, got)
		}
	}
	// The sandbox switches are read alongside it (sandbox_grant.go): the off
	// switch closes every OAuth surface too.
	got := toolOptionsFromEnv(func(k string) string {
		return map[string]string{"MCP_SANDBOX_TOOLS": "off", "MCP_SANDBOX_TOOLS_OAUTH": "true", "MCP_JOB_EXEC_TOOL": "on"}[k]
	})
	if got != (mcpserver.Options{SandboxToolsOff: true, SandboxToolsForOAuthSessions: false, JobExecTool: true}) {
		t.Errorf("all switches: %+v", got)
	}
	got = toolOptionsFromEnv(func(k string) string {
		return map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": "true", "MCP_JOB_EXEC_TOOL": "on"}[k]
	})
	if got != (mcpserver.Options{SandboxToolsForOAuthSessions: true, JobExecTool: true}) {
		t.Errorf("OAuth and job exec switches: %+v", got)
	}
	// newOAuthServer reads the same switch.
	saved := getenv
	t.Cleanup(func() { getenv = saved })
	getenv = func(k string) string { return map[string]string{"MCP_JOB_EXEC_TOOL": "on"}[k] }
	if !newOAuthServer(newMemoryStore(), nil).jobExec {
		t.Error("MCP_JOB_EXEC_TOOL=on did not turn the scope on")
	}
}

// Scope handling with the switch on is what it always was, with one more
// scope known: unknown scopes are dropped, not refused; a scope string that
// is not one is refused; buildpulse.read is on every authorization.
func TestNormalizeScopeWithJobExec(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		dropped  int
	}{
		{"", defaultScope, 0},
		{"buildpulse.read", defaultScope, 0},
		{"buildpulse.jobs.exec", bothScopes, 0},
		{"buildpulse.jobs.exec buildpulse.read", bothScopes, 0},
		{"buildpulse.jobs.exec buildpulse.jobs.exec", bothScopes, 0},
		{"openid buildpulse.jobs.exec admin sandbox:write", bothScopes, 3},
		{"openid profile email offline_access", defaultScope, 4},
		{"BUILDPULSE.JOBS.EXEC", defaultScope, 1}, // scope names are case sensitive
		{"buildpulse.jobs.execute buildpulse.jobs", defaultScope, 2},
	} {
		got, dropped, err := normalizeScopeFor(tc.in, supportedScopesWithJobExec)
		if err != nil || got != tc.want || len(dropped) != tc.dropped {
			t.Errorf("%q: got %q, dropped %v, err %v; want %q with %d dropped", tc.in, got, dropped, err, tc.want, tc.dropped)
		}
	}
	for _, bad := range []string{"buildpulse.jobs.exec\nadmin", `buildpulse.jobs.exec "x"`, strings.Repeat("a", maxScopeLen+1)} {
		if got, _, err := normalizeScopeFor(bad, supportedScopesWithJobExec); err == nil {
			t.Errorf("%.30q accepted as %q", bad, got)
		}
	}
	// With the switch off the scope is one more unknown name.
	if got, dropped, err := normalizeScope(bothScopes); err != nil || got != defaultScope || len(dropped) != 1 {
		t.Errorf("switch off: got %q, dropped %v, err %v", got, dropped, err)
	}

	s, _ := newTestServer()
	s.cognitoDomain, s.cognitoClientID, s.jobExec = "https://oauth.example.com", "cid", true
	if got := metadataScopes(t, s); !reflect.DeepEqual(got, []string{"buildpulse.read", "buildpulse.jobs.exec"}) {
		t.Errorf("scopes_supported with the switch on = %v", got)
	}
}

// The protected-resource document lists scopes only while the switch is on;
// with it off the document is the one clients have always been served.
func TestProtectedResourceListsScopesOnlyWithTheSwitchOn(t *testing.T) {
	for _, on := range []bool{false, true} {
		oauth := newOAuthServer(newMemoryStore(), plaintextCrypter{})
		oauth.jobExec = on
		h := newHandler(serverDeps{platformURL: "https://platform.example.test", hostname: "test-task", oauth: oauth})
		for _, path := range []string{wellKnownProtectedResrc, wellKnownProtectedRsrcMCP} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			var doc map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			scopes, listed := doc["scopes_supported"]
			switch {
			case !on && listed:
				t.Errorf("%s lists scopes with the switch off: %v", path, scopes)
			case !on && len(doc) != 4:
				t.Errorf("%s changed with the switch off: %v", path, doc)
			case on && fmt.Sprint(scopes) != "[buildpulse.read buildpulse.jobs.exec]":
				t.Errorf("%s with the switch on lists %v", path, scopes)
			}
		}
	}
}

// The hosted route table lists run_in_job for an OAuth session only with the
// switch on, and never for a bp_ API token.
func TestWiredJobExecToolGate(t *testing.T) {
	const apiToken = "bp_4444444444444444444444444444444444444444444444444444444444444444"
	const oauthSession = "5555555555555555555555555555555555555555"
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	defer platform.Close()
	handler := func(opts mcpserver.Options) http.Handler {
		return newHandler(serverDeps{platformURL: platform.URL, hostname: "test-task",
			oauth: newOAuthServer(newMemoryStore(), plaintextCrypter{}), tools: opts})
	}

	off := handler(mcpserver.Options{})
	base := listedTools(t, off, oauthSession)
	if base["run_in_job"] || listedTools(t, off, apiToken)["run_in_job"] {
		t.Fatal("run_in_job is listed with the switch off")
	}

	on := handler(mcpserver.Options{JobExecTool: true})
	withTool := listedTools(t, on, oauthSession)
	if !withTool["run_in_job"] || len(withTool) != len(base)+1 {
		t.Errorf("an OAuth session with the switch on: %d tools (was %d), run_in_job listed=%t", len(withTool), len(base), withTool["run_in_job"])
	}
	forToken := listedTools(t, on, apiToken)
	if forToken["run_in_job"] || len(forToken) != len(base) {
		t.Errorf("a bp_ API token with the switch on: %d tools, run_in_job listed=%t", len(forToken), forToken["run_in_job"])
	}
}
