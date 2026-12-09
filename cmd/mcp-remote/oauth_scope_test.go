package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNormalizeScope(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		dropped  int
	}{
		{"", defaultScope, 0},
		{"buildpulse.read", defaultScope, 0},
		{"buildpulse.read buildpulse.read", defaultScope, 0},
		{"  buildpulse.read  ", defaultScope, 0},
		{"openid profile email offline_access", defaultScope, 4},
		{"buildpulse.read openid", defaultScope, 1},
		{"buildpulse.write admin sandbox:write", defaultScope, 3},
		{"BUILDPULSE.READ", defaultScope, 1}, // scope names are case sensitive
	} {
		got, dropped, err := normalizeScope(tc.in)
		if err != nil || got != tc.want || len(dropped) != tc.dropped {
			t.Errorf("%q: got %q, dropped %v, err %v; want %q with %d dropped", tc.in, got, dropped, err, tc.want, tc.dropped)
		}
	}
	for _, bad := range []string{
		"buildpulse.read\nadmin",
		"buildpulse.read\tadmin",
		"buildpulse.read\x00",
		`buildpulse.read "quoted"`,
		`back\slash`,
		"café",
		strings.Repeat("a", maxScopeLen+1),
		strings.TrimSpace(strings.Repeat("s ", maxScopeTokens+1)),
	} {
		if got, _, err := normalizeScope(bad); err == nil {
			t.Errorf("%.30q accepted as %q", bad, got)
		}
	}
}

func authorizeWithScope(t *testing.T, scope string) (*httptest.ResponseRecorder, *memoryStore) {
	t.Helper()
	s, mem := newTestServer()
	s.cognitoDomain = "https://oauth.example.com"
	s.cognitoClientID = "test-cognito-client"
	_ = mem.PutClient(context.Background(), &registeredClient{ClientID: "mcp_test", RedirectURIs: []string{"https://app.example/cb"}})
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {"mcp_test"},
		"redirect_uri":          {"https://app.example/cb"},
		"code_challenge":        {"abcdefg"},
		"code_challenge_method": {"S256"},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	w := httptest.NewRecorder()
	s.authorize(w, httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil))
	return w, mem
}

// What is stored for an authorization (and so reported by every token
// response) is the scope this server has, whatever the client asked for.
func TestAuthorizeRecordsOnlySupportedScopes(t *testing.T) {
	for _, asked := range []string{"", "buildpulse.read", "openid email buildpulse.read offline_access", "admin sandbox:write everything"} {
		w, mem := authorizeWithScope(t, asked)
		if w.Code != http.StatusFound {
			t.Fatalf("scope %q: status %d: %s", asked, w.Code, w.Body.String())
		}
		n := 0
		mem.pending.Range(func(_, v any) bool {
			n++
			if got := v.(*pendingAuth).Scope; got != defaultScope {
				t.Errorf("scope %q was recorded as %q", asked, got)
			}
			return true
		})
		if n != 1 {
			t.Fatalf("scope %q: %d pending authorizations", asked, n)
		}
	}
}

func TestAuthorizeRefusesAMalformedScope(t *testing.T) {
	w, mem := authorizeWithScope(t, "buildpulse.read\nforged-log-line")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", w.Code)
	}
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body.Error != "invalid_scope" {
		t.Errorf("error %q, want invalid_scope", body.Error)
	}
	mem.pending.Range(func(_, _ any) bool { t.Error("a malformed scope was stored"); return false })
}

// A refresh without client_id is still accepted (clients in use may send
// none), and the server notes it so the requirement can be decided on facts.
// A client_id that is sent must still be the token's own.
func TestRefreshWithoutClientIDIsAcceptedAndNoted(t *testing.T) {
	s, mem := newTestServer()
	cog := stubCognito(t, 200, "user-123", "user@example.com")
	defer cog.Close()
	s.cognitoDomain = cog.URL
	s.cognitoClientID = "cid"
	seedRefresh(t, s, mem, "refresh-no-client", "upstream-cognito-refresh")

	var buf bytes.Buffer
	saved := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(saved) })

	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"refresh-no-client"}}
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.token(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(buf.String(), "no client_id presented") {
		t.Errorf("the refresh without client_id was not noted:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "refresh-no-client") {
		t.Errorf("the refresh token is in the log:\n%s", buf.String())
	}

	buf.Reset()
	seedRefresh(t, s, mem, "refresh-with-client", "upstream-cognito-refresh")
	if w := postRefresh(s, "refresh-with-client", "mcp_test"); w.Code != http.StatusOK {
		t.Fatalf("with client_id: %d", w.Code)
	}
	if strings.Contains(buf.String(), "no client_id presented") {
		t.Error("a refresh that named its client was noted as not naming it")
	}
	seedRefresh(t, s, mem, "refresh-wrong-client", "upstream-cognito-refresh")
	if w := postRefresh(s, "refresh-wrong-client", "mcp_other"); w.Code != http.StatusBadRequest {
		t.Errorf("another client's id was accepted: %d", w.Code)
	}
}
