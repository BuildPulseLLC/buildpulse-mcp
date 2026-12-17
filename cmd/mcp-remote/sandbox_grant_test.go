package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
)

const (
	claudeRedirect  = "https://claude.ai/api/mcp/auth_callback"
	chatGPTRedirect = "https://chatgpt.com/connector_platform_oauth_redirect"
	localRedirect   = "http://localhost:53124/callback"

	orgAcme   = "11111111-1111-4111-8111-111111111111"
	orgGlobex = "22222222-2222-4222-8222-222222222222"
	orgViewer = "33333333-3333-4333-8333-333333333333"
)

// --- surfaces and switches --------------------------------------------------

func TestClientSurface(t *testing.T) {
	cases := map[string]string{
		chatGPTRedirect:                       surfaceChatGPT,
		"https://CHATGPT.com/cb":              surfaceChatGPT,
		"https://platform.openai.com/apps/cb": surfaceChatGPT,
		"https://openai.com/cb":               surfaceChatGPT,
		claudeRedirect:                        surfaceGeneral,
		localRedirect:                         surfaceGeneral,
		"cursor://anysphere.cursor-mcp/oauth": surfaceGeneral,
		"https://notchatgpt.com/cb":           surfaceGeneral,
		"https://chatgpt.com.evil.example/cb": surfaceGeneral,
		"https://evil.example/chatgpt.com":    surfaceGeneral,
		"https://evil.example/?h=chatgpt.com": surfaceGeneral,
		"://not a url":                        surfaceGeneral,
		"":                                    surfaceGeneral,
	}
	for uri, want := range cases {
		if got := clientSurface(uri); got != want {
			t.Errorf("clientSurface(%q) = %q, want %q", uri, got, want)
		}
	}
}

func TestSandboxPolicyFromEnv(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want sandboxPolicy
	}{
		// Nothing set: no OAuth session is offered sandboxes.
		{nil, sandboxPolicy{}},
		{map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": "true"}, sandboxPolicy{OAuth: true}},
		{map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": " TRUE "}, sandboxPolicy{OAuth: true}},
		{map[string]string{"MCP_SANDBOX_TOOLS_CHATGPT": "true"}, sandboxPolicy{ChatGPT: true}},
		{map[string]string{"MCP_SANDBOX_TOOLS": "off", "MCP_SANDBOX_TOOLS_OAUTH": "true", "MCP_SANDBOX_TOOLS_CHATGPT": "true"},
			sandboxPolicy{Off: true, OAuth: true, ChatGPT: true}},
		// Only the exact words are switches: a typo must not open anything.
		{map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": "1"}, sandboxPolicy{}},
		{map[string]string{"MCP_SANDBOX_TOOLS_OAUTH": "on"}, sandboxPolicy{}},
		{map[string]string{"MCP_SANDBOX_TOOLS_CHATGPT": "yes"}, sandboxPolicy{}},
		{map[string]string{"MCP_SANDBOX_TOOLS": "false"}, sandboxPolicy{}},
	}
	for _, tc := range cases {
		if got := sandboxPolicyFromEnv(func(k string) string { return tc.env[k] }); got != tc.want {
			t.Errorf("%v: got %+v, want %+v", tc.env, got, tc.want)
		}
	}
}

// The two OAuth surfaces are independent switches, the off switch beats both,
// and a surface this server does not know is never offered.
func TestSandboxPolicyOffered(t *testing.T) {
	cases := []struct {
		p                        sandboxPolicy
		general, chatgpt, anyOAu bool
	}{
		{sandboxPolicy{}, false, false, false},
		{sandboxPolicy{OAuth: true}, true, false, true},
		{sandboxPolicy{ChatGPT: true}, false, true, true},
		{sandboxPolicy{OAuth: true, ChatGPT: true}, true, true, true},
		{sandboxPolicy{Off: true, OAuth: true, ChatGPT: true}, false, false, false},
	}
	for _, tc := range cases {
		if got := tc.p.offered(surfaceGeneral); got != tc.general {
			t.Errorf("%+v general = %t", tc.p, got)
		}
		if got := tc.p.offered(surfaceChatGPT); got != tc.chatgpt {
			t.Errorf("%+v chatgpt = %t", tc.p, got)
		}
		if got := tc.p.anyOAuth(); got != tc.anyOAu {
			t.Errorf("%+v anyOAuth = %t", tc.p, got)
		}
		if tc.p.offered("") || tc.p.offered("something-else") {
			t.Errorf("%+v offers an unknown surface", tc.p)
		}
	}
}

func TestGrantedScope(t *testing.T) {
	cases := []struct {
		base    string
		sandbox bool
		want    string
	}{
		{defaultScope, false, "buildpulse.read"},
		{defaultScope, true, "buildpulse.read sandbox:write"},
		// A client that asked for the scope does not get it by asking.
		{"buildpulse.read sandbox:write", false, "buildpulse.read"},
		{"buildpulse.read sandbox:write", true, "buildpulse.read sandbox:write"},
		{"", true, "sandbox:write"},
	}
	for _, tc := range cases {
		if got := grantedScope(tc.base, tc.sandbox); got != tc.want {
			t.Errorf("grantedScope(%q, %t) = %q, want %q", tc.base, tc.sandbox, got, tc.want)
		}
	}
}

// --- the flow ----------------------------------------------------------------

// grantHarness is an OAuth server whose user is an owner of Acme and Globex
// and a plain member of a third organization, with the session write captured.
type grantHarness struct {
	s   *oauthServer
	mem *memoryStore

	mu       sync.Mutex
	sessions []mcpSession
	// admin is what the role lookup answers; adminErr makes it fail.
	admin    []sandboxOrg
	adminErr error
}

func newGrantHarness(t *testing.T, policy sandboxPolicy) *grantHarness {
	t.Helper()
	s, mem := newTestServer()
	cog := stubCognito(t, 200, "user-sub", "dev@customer.com")
	t.Cleanup(cog.Close)
	s.cognitoDomain = cog.URL
	s.cognitoClientID = "cid"
	s.sandbox = policy
	h := &grantHarness{s: s, mem: mem, admin: []sandboxOrg{{ID: orgAcme, Name: "Acme"}, {ID: orgGlobex, Name: "Globex"}}}
	s.userOrgs = func(context.Context, string, string) ([]string, error) {
		return []string{orgAcme, orgGlobex, orgViewer}, nil
	}
	s.sandboxOrgsFor = func(context.Context, string, string) ([]sandboxOrg, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return append([]sandboxOrg(nil), h.admin...), h.adminErr
	}
	s.persistSession = func(_ context.Context, _ string, sess mcpSession, _ time.Duration) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.sessions = append(h.sessions, sess)
		return nil
	}
	return h
}

func (h *grantHarness) lastSession(t *testing.T) mcpSession {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sessions) == 0 {
		t.Fatal("no session was written")
	}
	return h.sessions[len(h.sessions)-1]
}

// consentPageFor walks register, authorize and the Cognito callback, and
// returns the rendered consent page.
func (h *grantHarness) consentPageFor(t *testing.T, redirectURI, scope string) string {
	t.Helper()
	clientID := registerClient(t, h.s, "Test Client", redirectURI)
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"code_challenge": {pkceChallenge("verifier-123")}, "code_challenge_method": {"S256"}, "state": {"client-state"},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	w := httptest.NewRecorder()
	h.s.authorize(w, httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil))
	if w.Code != http.StatusFound {
		t.Fatalf("authorize: %d %s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	page := callbackFor(h.s, loc.Query().Get("state"))
	if page.Code != http.StatusOK {
		t.Fatalf("callback: %d %s", page.Code, page.Body.String())
	}
	return page.Body.String()
}

// approve posts the consent form with the given sandbox choice ("-" omits the
// field, as a page without the choice does) and exchanges the code.
func (h *grantHarness) approve(t *testing.T, page, redirectURI, sandboxOrg string) (status int, scope string, body string) {
	t.Helper()
	form := url.Values{"consent_key": {consentKeyFrom(t, page)}, "action": {"approve"}}
	if sandboxOrg != "-" {
		form.Set("sandbox_org", sandboxOrg)
	}
	req := httptest.NewRequest("POST", "/oauth/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.s.consent(w, req)
	var dest *url.URL
	switch {
	case w.Code == http.StatusFound:
		dest, _ = url.Parse(w.Header().Get("Location"))
	case w.Code == http.StatusOK:
		dest = handOffDest(t, w)
	default:
		return w.Code, "", w.Body.String()
	}
	code := dest.Query().Get("code")
	if code == "" {
		t.Fatalf("no code delivered: %s", dest)
	}
	auth, err := h.s.store.PopCode(context.Background(), code)
	if err != nil {
		t.Fatalf("code not stored: %v", err)
	}
	_ = h.s.store.PutCode(context.Background(), auth)
	tok := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {"verifier-123"},
		"client_id": {auth.ClientID}, "redirect_uri": {redirectURI}}
	treq := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(tok.Encode()))
	treq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tw := httptest.NewRecorder()
	h.s.token(tw, treq)
	var out struct {
		Scope string `json:"scope"`
	}
	_ = json.Unmarshal(tw.Body.Bytes(), &out)
	return tw.Code, out.Scope, tw.Body.String()
}

func hasSandboxChoice(page string) bool {
	return strings.Contains(page, `name="sandbox_org"`)
}

// A general MCP client with the switch on: the consent page offers the
// choice, says it costs money, names the caps and the organizations the user
// may spend for, and the default is read access only.
func TestConsentOffersSandboxesToAGeneralClient(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	page := h.consentPageFor(t, claudeRedirect, "")
	if !hasSandboxChoice(page) {
		t.Fatal("no sandbox choice on the consent page")
	}
	for _, want := range []string{
		"costs money", "billed per second", "payment card",
		"$" + consentDefaultCapUSD, "$" + consentMaxCapUSD, consentDefaultLifetime,
		"charged to <strong>Acme</strong>", "charged to <strong>Globex</strong>",
		`value="` + orgAcme + `"`, `value="` + orgGlobex + `"`,
		"owner or admin",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page does not say %q", want)
		}
	}
	// The default is the read-only radio, and it is the only one checked.
	if !strings.Contains(page, `<input type="radio" name="sandbox_org" value="" checked>No sandboxes. Read access only.`) {
		t.Error("read access only is not the default choice")
	}
	if n := strings.Count(page, " checked"); n != 1 {
		t.Errorf("%d inputs are checked, want only the read-only default", n)
	}
	// An organization where the user is not an owner or admin is not offered.
	if strings.Contains(page, orgViewer) {
		t.Error("an organization the user cannot spend for is offered")
	}
}

func TestSandboxGrantEndToEnd(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})

	// The user picks Globex: the session carries the grant for Globex only.
	page := h.consentPageFor(t, claudeRedirect, "")
	status, scope, body := h.approve(t, page, claudeRedirect, orgGlobex)
	if status != http.StatusOK {
		t.Fatalf("token: %d %s", status, body)
	}
	if scope != "buildpulse.read sandbox:write" {
		t.Errorf("scope = %q", scope)
	}
	sess := h.lastSession(t)
	if sess.SandboxOrgID != orgGlobex || sess.Surface != surfaceGeneral || sess.ClientID == "" || sess.UserEmail != "dev@customer.com" {
		t.Errorf("session: %+v", sess)
	}

	// The default choice, and a page posted without the field: read only.
	for _, choice := range []string{"", "-"} {
		page := h.consentPageFor(t, claudeRedirect, "")
		_, scope, _ := h.approve(t, page, claudeRedirect, choice)
		if scope != "buildpulse.read" {
			t.Errorf("choice %q: scope = %q, want read only", choice, scope)
		}
		if sess := h.lastSession(t); sess.SandboxOrgID != "" {
			t.Errorf("choice %q: session has a sandbox organization: %+v", choice, sess)
		}
	}
}

// Asking for the scope is not consent: a client that requests sandbox:write
// gets a read-only session unless the user makes the choice.
func TestRequestedScopeAloneGrantsNothing(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	page := h.consentPageFor(t, localRedirect, "buildpulse.read sandbox:write")
	_, scope, _ := h.approve(t, page, localRedirect, "")
	if scope != "buildpulse.read" {
		t.Errorf("scope = %q, want read only", scope)
	}
	if sess := h.lastSession(t); sess.SandboxOrgID != "" {
		t.Errorf("session: %+v", sess)
	}
}

// ChatGPT is its own switch. With only the general switch on, a ChatGPT
// connector's consent page has no sandbox choice at all, and a forged choice
// is refused: the surface a plugin review covers stays read-only.
func TestChatGPTIsNotOfferedSandboxesUntilItsSwitch(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	page := h.consentPageFor(t, chatGPTRedirect, "buildpulse.read sandbox:write")
	if hasSandboxChoice(page) || strings.Contains(strings.ToLower(page), "sandbox") {
		t.Fatal("the ChatGPT consent page mentions sandboxes")
	}
	// The same page as a server with no sandbox switch at all renders.
	plain := newGrantHarness(t, sandboxPolicy{}).consentPageFor(t, chatGPTRedirect, "")
	strip := regexp.MustCompile(`name="consent_key" value="[0-9a-f]+"`)
	if strip.ReplaceAllString(page, "") != strip.ReplaceAllString(plain, "") {
		t.Error("the ChatGPT consent page differs from the page before the sandbox grant existed")
	}

	// A forged choice for an organization the user does own: refused outright.
	status, _, body := h.approve(t, page, chatGPTRedirect, orgAcme)
	if status != http.StatusBadRequest || !strings.Contains(body, "not available") {
		t.Fatalf("forged choice on ChatGPT: %d %s", status, body)
	}
	if len(h.sessions) != 0 {
		t.Fatalf("a session was written for a refused approval: %+v", h.sessions)
	}

	// The honest path still works, read-only.
	page = h.consentPageFor(t, chatGPTRedirect, "")
	if _, scope, _ := h.approve(t, page, chatGPTRedirect, "-"); scope != "buildpulse.read" {
		t.Errorf("ChatGPT scope = %q", scope)
	}
	if sess := h.lastSession(t); sess.SandboxOrgID != "" || sess.Surface != surfaceChatGPT {
		t.Errorf("ChatGPT session: %+v", sess)
	}
}

func TestChatGPTSwitchOpensChatGPTOnly(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{ChatGPT: true})
	if page := h.consentPageFor(t, claudeRedirect, ""); hasSandboxChoice(page) {
		t.Error("the ChatGPT switch opened a general client")
	}
	page := h.consentPageFor(t, chatGPTRedirect, "")
	if !hasSandboxChoice(page) {
		t.Fatal("the ChatGPT switch did not open ChatGPT")
	}
	if _, scope, _ := h.approve(t, page, chatGPTRedirect, orgAcme); scope != "buildpulse.read sandbox:write" {
		t.Errorf("scope = %q", scope)
	}
	if sess := h.lastSession(t); sess.SandboxOrgID != orgAcme || sess.Surface != surfaceChatGPT {
		t.Errorf("session: %+v", sess)
	}
}

// Nobody is offered the choice when every switch is unset, when the off
// switch is set, or when the user is not an owner or admin anywhere.
func TestNoSandboxChoiceWithoutSwitchOrRole(t *testing.T) {
	for name, p := range map[string]sandboxPolicy{
		"no switch":  {},
		"off switch": {Off: true, OAuth: true, ChatGPT: true},
	} {
		h := newGrantHarness(t, p)
		if page := h.consentPageFor(t, claudeRedirect, ""); hasSandboxChoice(page) || strings.Contains(strings.ToLower(page), "sandbox") {
			t.Errorf("%s: the consent page mentions sandboxes", name)
		}
	}
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	h.admin = nil
	if page := h.consentPageFor(t, claudeRedirect, ""); hasSandboxChoice(page) {
		t.Error("a user who is not an owner or admin anywhere is offered sandboxes")
	}
	h.admin, h.adminErr = []sandboxOrg{{ID: orgAcme, Name: "Acme"}}, errors.New("database down")
	if page := h.consentPageFor(t, claudeRedirect, ""); hasSandboxChoice(page) {
		t.Error("a failed role lookup still offered sandboxes")
	}
}

// The choice must be one the page showed. An organization the user belongs to
// but cannot spend for, and one they do not belong to, refuse the approval:
// no code, no session.
func TestSandboxChoiceMustBeOnTheScreen(t *testing.T) {
	for _, forged := range []string{orgViewer, "99999999-9999-4999-8999-999999999999", "anything"} {
		h := newGrantHarness(t, sandboxPolicy{OAuth: true})
		page := h.consentPageFor(t, claudeRedirect, "")
		status, _, body := h.approve(t, page, claudeRedirect, forged)
		if status != http.StatusBadRequest || !strings.Contains(body, "not available") {
			t.Errorf("%s: %d %s", forged, status, body)
		}
		if len(h.sessions) != 0 {
			t.Errorf("%s: a session was written", forged)
		}
	}
}

// An organization name is attacker-influenced text (anyone can name their
// organization): it is escaped like the client name.
func TestConsentEscapesOrganizationNames(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	h.admin = []sandboxOrg{{ID: orgAcme, Name: `</strong><script>alert(1)</script>`}}
	page := h.consentPageFor(t, claudeRedirect, "")
	if strings.Contains(page, "<script>") {
		t.Fatal("organization name was rendered unescaped")
	}
	if !strings.Contains(page, "&lt;script&gt;") {
		t.Error("organization name is missing from the page")
	}
}

// A grant is only as good as the role lookup at the moment the token is
// minted: if the user stopped being an admin between the consent page and
// the code exchange, the session is read-only.
func TestGrantIsRecheckedAtTheCodeExchange(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	page := h.consentPageFor(t, claudeRedirect, "")
	h.mu.Lock()
	h.admin = []sandboxOrg{{ID: orgAcme, Name: "Acme"}}
	h.mu.Unlock()
	_, scope, _ := h.approve(t, page, claudeRedirect, orgGlobex)
	if scope != "buildpulse.read" {
		t.Errorf("scope = %q, want read only once the role is gone", scope)
	}
	if sess := h.lastSession(t); sess.SandboxOrgID != "" {
		t.Errorf("session: %+v", sess)
	}
}

// --- refresh -----------------------------------------------------------------

func (h *grantHarness) seedGrantedRefresh(t *testing.T, token, surface, org string) {
	t.Helper()
	enc, err := h.s.crypter.Encrypt(context.Background(), "upstream-cognito-refresh")
	if err != nil {
		t.Fatal(err)
	}
	_ = h.mem.PutRefresh(context.Background(), &refreshToken{
		HashedToken: hashTokenB64(token), ClientID: "mcp_test", Scope: defaultScope,
		UserSubject: "user-sub", UserEmail: "dev@customer.com", OrganizationIDs: []string{orgAcme, orgGlobex},
		CognitoRefreshEnc: enc, Expires: time.Now().Add(time.Hour), Surface: surface, SandboxOrgID: org,
	})
}

func refreshOnce(t *testing.T, h *grantHarness, token string) (scope, next string) {
	t.Helper()
	w := postRefresh(h.s, token, "mcp_test")
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.Scope, out.RefreshToken
}

// Every refresh decides the grant again. It survives while nothing changed;
// it ends when the operator closes the surface, when the role is taken away
// and when the role lookup fails; and because the refresh token keeps the
// user's choice, it comes back when the reason it ended is gone.
func TestRefreshDecidesTheGrantAgain(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	h.seedGrantedRefresh(t, "r1", surfaceGeneral, orgGlobex)

	scope, r2 := refreshOnce(t, h, "r1")
	if scope != "buildpulse.read sandbox:write" || h.lastSession(t).SandboxOrgID != orgGlobex {
		t.Fatalf("unchanged: scope %q session %+v", scope, h.lastSession(t))
	}

	// The role is taken away.
	h.mu.Lock()
	h.admin = []sandboxOrg{{ID: orgAcme, Name: "Acme"}}
	h.mu.Unlock()
	scope, r3 := refreshOnce(t, h, r2)
	if scope != "buildpulse.read" || h.lastSession(t).SandboxOrgID != "" {
		t.Fatalf("role removed: scope %q session %+v", scope, h.lastSession(t))
	}

	// The lookup fails: closed, not last-known.
	h.mu.Lock()
	h.admin, h.adminErr = []sandboxOrg{{ID: orgGlobex, Name: "Globex"}}, errors.New("database down")
	h.mu.Unlock()
	scope, r4 := refreshOnce(t, h, r3)
	if scope != "buildpulse.read" || h.lastSession(t).SandboxOrgID != "" {
		t.Fatalf("lookup failed: scope %q session %+v", scope, h.lastSession(t))
	}

	// The role is back: so is the grant, for the organization first chosen.
	h.mu.Lock()
	h.adminErr = nil
	h.mu.Unlock()
	scope, r5 := refreshOnce(t, h, r4)
	if scope != "buildpulse.read sandbox:write" || h.lastSession(t).SandboxOrgID != orgGlobex {
		t.Fatalf("role restored: scope %q session %+v", scope, h.lastSession(t))
	}

	// The operator closes the surface.
	h.s.sandbox = sandboxPolicy{}
	scope, r6 := refreshOnce(t, h, r5)
	if scope != "buildpulse.read" || h.lastSession(t).SandboxOrgID != "" {
		t.Fatalf("surface closed: scope %q session %+v", scope, h.lastSession(t))
	}
	// The off switch too.
	h.s.sandbox = sandboxPolicy{Off: true, OAuth: true}
	if scope, _ := refreshOnce(t, h, r6); scope != "buildpulse.read" {
		t.Fatalf("off switch: scope %q", scope)
	}
}

// A ChatGPT session's grant follows the ChatGPT switch, not the general one,
// and a refresh token from before surfaces existed (no surface) holds none.
func TestRefreshHonoursTheSurfaceSwitch(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	h.seedGrantedRefresh(t, "c1", surfaceChatGPT, orgAcme)
	scope, c2 := refreshOnce(t, h, "c1")
	if scope != "buildpulse.read" || h.lastSession(t).SandboxOrgID != "" {
		t.Fatalf("ChatGPT switch off: scope %q session %+v", scope, h.lastSession(t))
	}
	h.s.sandbox = sandboxPolicy{OAuth: true, ChatGPT: true}
	if scope, _ := refreshOnce(t, h, c2); scope != "buildpulse.read sandbox:write" {
		t.Fatalf("ChatGPT switch on: scope %q", scope)
	}

	h.seedGrantedRefresh(t, "old", "", orgAcme)
	if scope, _ := refreshOnce(t, h, "old"); scope != "buildpulse.read" {
		t.Fatalf("no surface recorded: scope %q", scope)
	}
}

// --- what is stored ------------------------------------------------------------

func TestSessionDocument(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	plain := sessionDocument("h", mcpSession{UserSubject: "sub", UserEmail: "e@x.io", OrganizationIDs: []string{orgAcme},
		ClientID: "mcp_1", Surface: surfaceChatGPT}, now, time.Hour)
	if !reflect.DeepEqual(plain["scopes"], []string{defaultScope}) {
		t.Errorf("a session without the grant: scopes %v, want only the read scope", plain["scopes"])
	}
	if _, has := plain["sandboxOrganizationId"]; has {
		t.Error("a session without the grant has a sandbox organization")
	}
	if plain["clientSurface"] != surfaceChatGPT || plain["clientId"] != "mcp_1" || plain["hashedToken"] != "h" ||
		plain["cognitoSub"] != "sub" || plain["cognitoEmail"] != "e@x.io" || !plain["expiresAt"].(time.Time).Equal(now.Add(time.Hour)) {
		t.Errorf("plain session: %v", plain)
	}

	granted := sessionDocument("h", mcpSession{OrganizationIDs: []string{orgAcme, orgGlobex}, Surface: surfaceGeneral, SandboxOrgID: orgGlobex}, now, time.Hour)
	if !reflect.DeepEqual(granted["scopes"], []string{defaultScope, sandboxScope}) || granted["sandboxOrganizationId"] != orgGlobex {
		t.Errorf("granted session: %v", granted)
	}

	// The approved scopes are kept (run_in_job's buildpulse.jobs.exec), and
	// sandbox:write is never taken from them: only the grant adds it.
	scoped := sessionDocument("h", mcpSession{OrganizationIDs: []string{orgAcme},
		Scopes: []string{defaultScope, jobExecScope, sandboxScope}}, now, time.Hour)
	if !reflect.DeepEqual(scoped["scopes"], []string{defaultScope, jobExecScope}) {
		t.Errorf("approved scopes without the grant: %v", scoped["scopes"])
	}
	both := sessionDocument("h", mcpSession{OrganizationIDs: []string{orgAcme},
		Scopes: []string{defaultScope, jobExecScope}, SandboxOrgID: orgAcme}, now, time.Hour)
	if !reflect.DeepEqual(both["scopes"], []string{defaultScope, jobExecScope, sandboxScope}) {
		t.Errorf("approved scopes with the grant: %v", both["scopes"])
	}

	// A grant for an organization the session is not a member of is never stored.
	stray := sessionDocument("h", mcpSession{OrganizationIDs: []string{orgAcme}, SandboxOrgID: orgGlobex}, now, time.Hour)
	if _, has := stray["sandboxOrganizationId"]; has || contains(stray["scopes"].([]string), sandboxScope) {
		t.Errorf("a grant outside the session's organizations was stored: %v", stray)
	}
}

// Every field of the three stored structs survives DynamoDB's item shape. The
// fixtures set every field, and the test fails if one is left at its zero
// value, so a field added later cannot be forgotten in the conversions.
func TestDynamoItemsKeepEveryField(t *testing.T) {
	when := time.Unix(1790000000, 0).UTC()
	allSet := func(v any) {
		t.Helper()
		rv := reflect.ValueOf(v).Elem()
		for i := 0; i < rv.NumField(); i++ {
			if rv.Field(i).IsZero() {
				t.Fatalf("%s.%s is not set in the fixture: set it, and carry it in store_dynamo.go", rv.Type().Name(), rv.Type().Field(i).Name)
			}
		}
	}
	roundTrip := func(in, out any) {
		t.Helper()
		m, err := attributevalue.MarshalMap(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := attributevalue.UnmarshalMap(m, out); err != nil {
			t.Fatal(err)
		}
	}

	code := &authorizationCode{Code: "c", ClientID: "mcp_1", RedirectURI: claudeRedirect, CodeChallenge: "ch", Scope: defaultScope,
		UserSubject: "sub", UserEmail: "e@x.io", OrganizationIDs: []string{orgAcme}, CognitoRefreshEnc: "enc", Expires: when,
		Surface: surfaceGeneral, SandboxOrgID: orgAcme, CognitoApp: cognitoAppSSO}
	allSet(code)
	var codeItem dynamoCodeItem
	roundTrip(codeToItem(code), &codeItem)
	if got := codeFromItem(codeItem); !reflect.DeepEqual(got, code) {
		t.Errorf("code:\n got %+v\nwant %+v", got, code)
	}

	pending := &pendingAuth{ClientID: "mcp_1", RedirectURI: claudeRedirect, CodeChallenge: "ch", OriginalState: "st", Scope: defaultScope,
		Expires: when, ClientName: "Claude", UserSubject: "sub", UserEmail: "e@x.io", OrganizationIDs: []string{orgAcme, orgGlobex},
		CognitoRefreshEnc: "enc", Surface: surfaceGeneral, SandboxOrgs: []sandboxOrg{{ID: orgAcme, Name: "Acme"}, {ID: orgGlobex, Name: "Globex"}},
		CognitoApp: cognitoAppSSO, CognitoVerifier: "verifier"}
	allSet(pending)
	var pendingItem dynamoPendingItem
	roundTrip(pendingToItem("state-1", pending), &pendingItem)
	if got := pendingFromItem(pendingItem); !reflect.DeepEqual(got, pending) {
		t.Errorf("pending:\n got %+v\nwant %+v", got, pending)
	}

	refresh := &refreshToken{HashedToken: "h", ClientID: "mcp_1", Scope: defaultScope, UserSubject: "sub", UserEmail: "e@x.io",
		OrganizationIDs: []string{orgAcme}, CognitoRefreshEnc: "enc", Expires: when, Surface: surfaceChatGPT, SandboxOrgID: orgAcme, CognitoApp: cognitoAppSSO}
	allSet(refresh)
	var refreshItem dynamoRefreshItem
	roundTrip(refreshToItem(refresh), &refreshItem)
	if got := refreshFromItem(refreshItem); !reflect.DeepEqual(got, refresh) {
		t.Errorf("refresh:\n got %+v\nwant %+v", got, refresh)
	}
}

// --- what a person reads on the consent page ----------------------------------

// The sandbox paragraph is read by a person deciding whether to let an
// application spend money. It states the cost plainly, makes no comparison
// with any other product (the same rule the tool descriptions follow), and
// uses no em dash.
func TestConsentSandboxCopy(t *testing.T) {
	h := newGrantHarness(t, sandboxPolicy{OAuth: true})
	page := h.consentPageFor(t, claudeRedirect, "")
	start := strings.Index(page, "<fieldset>")
	end := strings.Index(page, "</fieldset>")
	if start < 0 || end < start {
		t.Fatal("no sandbox section")
	}
	copyText := page[start:end]
	banned := regexp.MustCompile(`(?i)\bfaster\b|\bcheaper\b|\bhalf the cost\b|\bbetter than\b|\bsav(e|ed|es|ing|ings)\b|\bspeed-?up\b|\bfree\b|\be2b\b|\bdaytona\b|\bmodal\b|—|–`)
	if m := banned.FindString(copyText); m != "" {
		t.Errorf("sandbox consent copy contains %q", m)
	}
	// No per-minute price is written into the page: it would go stale.
	if regexp.MustCompile(`0\.00\d`).MatchString(copyText) {
		t.Error("sandbox consent copy names a per-minute price")
	}
}
