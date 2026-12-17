package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	ssoTestProvider = "sso-a1b2c3d4e5f6a1b2c3d4e5f6"
	ssoTestMCPApp   = "mcp-cognito-client"
	ssoTestWebApp   = "web-cognito-client"
)

// ssoServer is a test server with the email step on and a lookup that returns
// the given routes by email domain.
func ssoServer(t *testing.T, routes map[string]ssoRoute) (*oauthServer, *memoryStore) {
	t.Helper()
	s, mem := newTestServer()
	s.cognitoDomain = "https://oauth.example.com"
	s.cognitoClientID = ssoTestMCPApp
	s.cognitoSecret = "mcp-secret"
	s.cognitoSSOClientID = ssoTestWebApp
	s.ssoMinLatency = 0
	s.ssoLookup = func(_ context.Context, email string) (ssoRoute, error) {
		if r, ok := routes[ssoEmailDomain(email)]; ok {
			return r, nil
		}
		return ssoRoute{}, nil
	}
	_ = mem.PutClient(context.Background(), &registeredClient{ClientID: "mcp_test", RedirectURIs: []string{"https://app.example/cb"}})
	return s, mem
}

func authorizeParams() url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {"mcp_test"},
		"redirect_uri":          {"https://app.example/cb"},
		"code_challenge":        {pkceChallenge("verifier-for-the-mcp-client-0123456789")},
		"code_challenge_method": {"S256"},
		"state":                 {"orig-state"},
	}
}

func doAuthorize(s *oauthServer, method string, params url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if method == "POST" {
		req = httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(params.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest("GET", "/oauth/authorize?"+params.Encode(), nil)
	}
	req.RemoteAddr = "203.0.113.9:1234"
	w := httptest.NewRecorder()
	s.authorize(w, req)
	return w
}

func pendingCount(mem *memoryStore) int {
	n := 0
	mem.pending.Range(func(_, _ any) bool { n++; return true })
	return n
}

func onlyPending(t *testing.T, s *oauthServer, mem *memoryStore, state string) *pendingAuth {
	t.Helper()
	p, err := mem.PopPending(context.Background(), state)
	if err != nil {
		t.Fatalf("no pending for state %q: %v", state, err)
	}
	return p
}

func TestSSOLoginDisabledWithoutClientIDIsUnchanged(t *testing.T) {
	s, mem := ssoServer(t, map[string]ssoRoute{"acme.com": {Found: true, Enforced: true, Provider: ssoTestProvider}})
	s.cognitoSSOClientID = ""
	p := authorizeParams()
	p.Set("login_hint", "alice@acme.com")
	w := doAuthorize(s, "GET", p)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", w.Code)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Query().Get("client_id") != ssoTestMCPApp || loc.Query().Get("identity_provider") != "" {
		t.Fatalf("unchanged flow expected, got %s", loc)
	}
	if pendingCount(mem) != 1 {
		t.Fatal("expected one pending record")
	}
}

func TestSSOLoginKillSwitch(t *testing.T) {
	t.Setenv(envSSOLogin, "off")
	s, _ := ssoServer(t, nil)
	w := doAuthorize(s, "GET", authorizeParams())
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (email step off)", w.Code)
	}
}

func TestSSOLoginAsksForEmailFirst(t *testing.T) {
	s, mem := ssoServer(t, nil)
	p := authorizeParams()
	p.Set("state", `x"><script>alert(1)</script>`)
	w := doAuthorize(s, "GET", p)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 page; body %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{`name="login_email"`, `name="login_mode" value="other"`, `action="/oauth/authorize"`, `name="client_id" value="mcp_test"`, `name="code_challenge_method" value="S256"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)") {
		t.Error("state was echoed unescaped")
	}
	if strings.Contains(body, "login_hint") {
		t.Error("login_* parameters must not be carried as hidden fields")
	}
	if got := w.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") || strings.Contains(got, "form-action") {
		t.Errorf("CSP = %q", got)
	}
	if pendingCount(mem) != 0 {
		t.Error("the email page must not create pending state")
	}
}

func TestSSOLoginEnforcedDomainGoesToItsProviderOnTheSSOClient(t *testing.T) {
	routes := map[string]ssoRoute{"acme.com": {Found: true, Enforced: true, Provider: ssoTestProvider}}
	for _, tc := range []struct {
		name   string
		method string
		mutate func(url.Values)
	}{
		{"form post with login_email", "POST", func(p url.Values) { p.Set("login_email", " Alice@ACME.com ") }},
		{"login_hint", "GET", func(p url.Values) { p.Set("login_hint", "alice@acme.com") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, mem := ssoServer(t, routes)
			p := authorizeParams()
			tc.mutate(p)
			w := doAuthorize(s, tc.method, p)
			if w.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302; %s", w.Code, w.Body.String())
			}
			loc, _ := url.Parse(w.Header().Get("Location"))
			if loc.Host != "oauth.example.com" || loc.Path != "/oauth2/authorize" {
				t.Fatalf("Location = %s", loc)
			}
			q := loc.Query()
			if q.Get("identity_provider") != ssoTestProvider || q.Get("client_id") != ssoTestWebApp {
				t.Fatalf("identity_provider/client_id = %q/%q", q.Get("identity_provider"), q.Get("client_id"))
			}
			if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("redirect_uri") != s.issuer+"/oauth/callback" {
				t.Fatalf("PKCE/redirect missing: %s", loc.RawQuery)
			}
			pend := onlyPending(t, s, mem, q.Get("state"))
			if pend.CognitoApp != cognitoAppSSO || pend.CognitoVerifier == "" || pkceChallenge(pend.CognitoVerifier) != q.Get("code_challenge") {
				t.Fatalf("pending = %+v", pend)
			}
			if pend.ClientID != "mcp_test" || pend.OriginalState != "orig-state" {
				t.Fatalf("original request lost: %+v", pend)
			}
		})
	}
}

// Everything that is not "this domain requires SSO" takes the old path.
func TestSSOLoginFallsBackToTheHostedPage(t *testing.T) {
	cases := map[string]struct {
		routes map[string]ssoRoute
		email  string
		mode   string
		err    error
	}{
		"unknown domain":                 {routes: nil, email: "bob@gmail.com"},
		"SSO available but not required": {routes: map[string]ssoRoute{"acme.com": {Found: true, Enforced: false, Provider: ssoTestProvider}}, email: "alice@acme.com"},
		"found=false":                    {routes: map[string]ssoRoute{"acme.com": {Found: false, Enforced: true, Provider: ssoTestProvider}}, email: "alice@acme.com"},
		"malformed provider name":        {routes: map[string]ssoRoute{"acme.com": {Found: true, Enforced: true, Provider: "evil&x=1"}}, email: "alice@acme.com"},
		"provider without the prefix":    {routes: map[string]ssoRoute{"acme.com": {Found: true, Enforced: true, Provider: "Google"}}, email: "alice@acme.com"},
		"user chose another method":      {routes: map[string]ssoRoute{"acme.com": {Found: true, Enforced: true, Provider: ssoTestProvider}}, email: "alice@acme.com", mode: "other"},
		"lookup error":                   {routes: map[string]ssoRoute{"acme.com": {Found: true, Enforced: true, Provider: ssoTestProvider}}, email: "alice@acme.com", err: errors.New("documentdb down")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s, mem := ssoServer(t, tc.routes)
			if tc.err != nil {
				s.ssoLookup = func(context.Context, string) (ssoRoute, error) { return ssoRoute{}, tc.err }
			}
			p := authorizeParams()
			p.Set("login_email", tc.email)
			if tc.mode != "" {
				p.Set("login_mode", tc.mode)
			}
			w := doAuthorize(s, "POST", p)
			if w.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302", w.Code)
			}
			loc, _ := url.Parse(w.Header().Get("Location"))
			q := loc.Query()
			if q.Get("client_id") != ssoTestMCPApp || q.Get("identity_provider") != "" || q.Get("code_challenge") != "" {
				t.Fatalf("expected the unchanged hosted path, got %s", loc)
			}
			if pend := onlyPending(t, s, mem, q.Get("state")); pend.CognitoApp != "" || pend.CognitoVerifier != "" {
				t.Fatalf("pending = %+v", pend)
			}
		})
	}
}

func TestSSOLoginRejectsBadEmailsAndRateLimits(t *testing.T) {
	s, mem := ssoServer(t, nil)
	for _, bad := range []string{"not-an-email", "a@b", "a b@acme.com", "<x>@acme.com", strings.Repeat("a", 300) + "@acme.com", "Alice <alice@acme.com>"} {
		p := authorizeParams()
		p.Set("login_email", bad)
		w := doAuthorize(s, "POST", p)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Enter a valid email address.") {
			t.Errorf("%q: status %d, want the page with a notice", bad, w.Code)
		}
	}
	if pendingCount(mem) != 0 {
		t.Error("a rejected email must not create pending state")
	}

	t.Run("a login_hint that is not an email is ignored, not an error", func(t *testing.T) {
		p := authorizeParams()
		p.Set("login_hint", "alice")
		w := doAuthorize(s, "GET", p)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Enter a valid") {
			t.Fatalf("status %d", w.Code)
		}
	})

	t.Run("rate limit", func(t *testing.T) {
		s2, _ := ssoServer(t, nil)
		s2.ssoLimiter = newRateLimiter(2, time.Minute)
		var last *httptest.ResponseRecorder
		for i := 0; i < 3; i++ {
			p := authorizeParams()
			p.Set("login_email", "bob@gmail.com")
			last = doAuthorize(s2, "POST", p)
		}
		if last.Code != http.StatusOK || !strings.Contains(last.Body.String(), "Too many attempts") {
			t.Fatalf("third lookup: status %d, want the rate limit notice", last.Code)
		}
	})
}

func TestSSOEmailDomainMatchesTheOtherServices(t *testing.T) {
	for in, want := range map[string]string{
		"alice@acme.com":   "acme.com",
		" Alice@ACME.com ": "acme.com",
		"a@acme.com.":      "acme.com",
		"a@eng.acme.com":   "eng.acme.com",
		"no-at":            "",
		"@acme.com":        "",
		"a@":               "",
		"a@ac me.com":      "",
	} {
		if got := ssoEmailDomain(in); got != want {
			t.Errorf("ssoEmailDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLookupSSORouteWithoutDatabaseIsAnError(t *testing.T) {
	if _, err := lookupSSORoute(context.Background(), "a@acme.com"); err == nil {
		t.Fatal("want an error when DocumentDB is not configured")
	}
}

// ---- the Cognito legs ----

type spyCognito struct {
	mu    sync.Mutex
	forms []url.Values
	auth  []string
	srv   *httptest.Server
}

func newSpyCognito(t *testing.T) *spyCognito {
	t.Helper()
	spy := &spyCognito{}
	spy.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		spy.mu.Lock()
		spy.forms = append(spy.forms, r.PostForm)
		spy.auth = append(spy.auth, r.Header.Get("Authorization"))
		spy.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": fakeIDToken("user-123", "alice@acme.com"), "refresh_token": "upstream-refresh"})
	}))
	t.Cleanup(spy.srv.Close)
	return spy
}

func TestCodeExchangeUsesTheClientThatSignedTheUserIn(t *testing.T) {
	spy := newSpyCognito(t)
	s, _ := ssoServer(t, nil)
	s.cognitoDomain = spy.srv.URL

	if _, _, err := s.exchangeCognitoCode(nil, cognitoAppSSO, "code-1", "the-verifier"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.exchangeCognitoCode(nil, "", "code-2", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.exchangeCognitoCode(nil, cognitoAppSSO, "code-3", ""); err == nil {
		t.Fatal("the SSO leg must not exchange a code without its PKCE verifier")
	}

	sso, mcp := spy.forms[0], spy.forms[1]
	if sso.Get("client_id") != ssoTestWebApp || sso.Get("code_verifier") != "the-verifier" || spy.auth[0] != "" {
		t.Errorf("SSO exchange: form %v auth %q (public client, PKCE, no secret)", sso, spy.auth[0])
	}
	if mcp.Get("client_id") != ssoTestMCPApp || mcp.Get("code_verifier") != "" || !strings.HasPrefix(spy.auth[1], "Basic ") {
		t.Errorf("MCP exchange: form %v auth %q (confidential client, secret)", mcp, spy.auth[1])
	}
	if len(spy.forms) != 2 {
		t.Errorf("%d token requests, want 2", len(spy.forms))
	}
}

func TestRefreshUsesTheClientThatIssuedTheRefreshToken(t *testing.T) {
	spy := newSpyCognito(t)
	s, mem := ssoServer(t, nil)
	s.cognitoDomain = spy.srv.URL
	s.userOrgs = func(context.Context, string, string) ([]string, error) { return []string{"org-1"}, nil }
	s.persistSession = func(context.Context, string, mcpSession, time.Duration) error { return nil }

	enc, _ := s.crypter.Encrypt(context.Background(), "upstream-refresh")
	for i, app := range []string{cognitoAppSSO, ""} {
		plain := []string{"rt-sso", "rt-mcp"}[i]
		_ = mem.PutRefresh(context.Background(), &refreshToken{
			HashedToken: hashTokenB64(plain), ClientID: "mcp_test", Scope: defaultScope, UserSubject: "user-123",
			UserEmail: "alice@acme.com", CognitoRefreshEnc: enc, Expires: time.Now().Add(time.Hour), CognitoApp: app,
		})
		if w := postRefresh(s, plain, "mcp_test"); w.Code != http.StatusOK {
			t.Fatalf("%s refresh: %d %s", plain, w.Code, w.Body.String())
		}
	}
	if spy.forms[0].Get("client_id") != ssoTestWebApp || spy.auth[0] != "" {
		t.Errorf("SSO refresh used client %q auth %q", spy.forms[0].Get("client_id"), spy.auth[0])
	}
	if spy.forms[1].Get("client_id") != ssoTestMCPApp || spy.auth[1] == "" {
		t.Errorf("MCP refresh used client %q auth %q", spy.forms[1].Get("client_id"), spy.auth[1])
	}
}

// The whole SSO leg end to end: authorize -> callback -> consent -> code carries the tag.
func TestSSOLegCarriesItsTagToTheCodeAndRefreshToken(t *testing.T) {
	spy := newSpyCognito(t)
	routes := map[string]ssoRoute{"acme.com": {Found: true, Enforced: true, Provider: ssoTestProvider}}
	s, mem := ssoServer(t, routes)
	s.cognitoDomain = spy.srv.URL
	s.userOrgs = func(context.Context, string, string) ([]string, error) { return []string{"org-1"}, nil }
	s.persistSession = func(context.Context, string, mcpSession, time.Duration) error { return nil }
	_ = mem.PutClient(context.Background(), &registeredClient{ClientID: "mcp_local", RedirectURIs: []string{localCB}})

	verifier := "verifier-for-the-mcp-client-0123456789-abcdef"
	p := authorizeParams()
	p.Set("client_id", "mcp_local")
	p.Set("redirect_uri", localCB)
	p.Set("code_challenge", pkceChallenge(verifier))
	p.Set("login_email", "alice@acme.com")
	w := doAuthorize(s, "POST", p)
	loc, _ := url.Parse(w.Header().Get("Location"))
	state := loc.Query().Get("state")
	cb := callbackFor(s, state)
	if cb.Code != http.StatusOK {
		t.Fatalf("callback: %d %s", cb.Code, cb.Body.String())
	}
	if spy.forms[0].Get("client_id") != ssoTestWebApp || spy.forms[0].Get("code_verifier") == "" {
		t.Fatalf("exchange form = %v", spy.forms[0])
	}

	// The verifier is spent: it is in no consent record.
	var consentRec *pendingAuth
	mem.pending.Range(func(k, v any) bool {
		if strings.HasPrefix(k.(string), consentPrefix) {
			consentRec = v.(*pendingAuth)
		}
		return true
	})
	if consentRec == nil || consentRec.CognitoApp != cognitoAppSSO || consentRec.CognitoVerifier != "" {
		t.Fatalf("consent record = %+v", consentRec)
	}
}

func TestCallbackReportsATriggerRefusalToTheClient(t *testing.T) {
	s, mem := ssoServer(t, nil)
	_ = mem.PutPending(context.Background(), "state-1", &pendingAuth{
		ClientID: "mcp_test", RedirectURI: "http://127.0.0.1:33418/cb", OriginalState: "client-state", Expires: time.Now().Add(time.Minute),
	})
	q := url.Values{
		"state":             {"state-1"},
		"error":             {"invalid_request"},
		"error_description": {"PreTokenGeneration failed with error SSO_REQUIRED."},
	}
	w := httptest.NewRecorder()
	s.callback(w, httptest.NewRequest("GET", "/oauth/callback?"+q.Encode(), nil))
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 back to the client; %s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Host != "127.0.0.1:33418" || loc.Query().Get("error") != "access_denied" || loc.Query().Get("state") != "client-state" {
		t.Fatalf("Location = %s", loc)
	}
	if d := loc.Query().Get("error_description"); !strings.HasPrefix(d, "SSO_REQUIRED") {
		t.Errorf("error_description = %q", d)
	}
	if _, err := mem.PopPending(context.Background(), "state-1"); err == nil {
		t.Error("the pending record must be consumed")
	}

	t.Run("unknown state is a page, not a redirect", func(t *testing.T) {
		w := httptest.NewRecorder()
		s.callback(w, httptest.NewRequest("GET", "/oauth/callback?state=nope&error=access_denied", nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status = %d", w.Code)
		}
	})
}

func TestDescribeCognitoErrorNeverEchoesRawText(t *testing.T) {
	got := describeCognitoError(`<script>alert(1)</script> PreTokenGeneration failed with error SSO_CONNECTION_INACTIVE.`)
	if got != "SSO_CONNECTION_INACTIVE: sign-in was refused" {
		t.Errorf("got %q", got)
	}
	if got := describeCognitoError("something <b>else</b>"); got != "sign-in was not completed" {
		t.Errorf("got %q", got)
	}
}
