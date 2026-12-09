package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BuildPulseLLC/buildpulse-mcp/internal/mcpserver"
)

const (
	edgeSandboxToken = "bp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	edgePlainToken   = "bp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	edgeSandboxID    = "0a1b2c3d-0000-4000-8000-123456789abc"
)

type edgeCall struct {
	method, path, idem string
	bytes              int
}

// edgePlatform is the Platform API as the edge tests need it: one token may
// use sandboxes, every other token is refused, and every call is recorded.
func edgePlatform(t *testing.T) (*httptest.Server, func() []edgeCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []edgeCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		mu.Lock()
		calls = append(calls, edgeCall{r.Method, r.URL.Path, r.Header.Get("Idempotency-Key"), int(n)})
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+edgeSandboxToken && r.Header.Get("Authorization") != "token "+edgeSandboxToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/sandboxes/quote":
			_, _ = w.Write([]byte(`{"size":"x64-2x","costPerMinuteUsd":0.0028}`))
		case r.URL.Path == "/api/me/organizations":
			_, _ = w.Write([]byte(`{"organizations":[{"id":"5b1f0c2e-1111-4222-8333-444455556666","name":"Acme"}]}`))
		case r.Method == http.MethodPut:
			_, _ = w.Write([]byte(`{"state":"done"}`))
		case strings.HasSuffix(r.URL.Path, "/exec"):
			_, _ = w.Write([]byte(`{"id":7,"state":"done","exitCode":0}`))
		default:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + edgeSandboxID + `","state":"ready"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []edgeCall { mu.Lock(); defer mu.Unlock(); return append([]edgeCall(nil), calls...) }
}

func edgeHandler(platformURL string) http.Handler {
	return newHandler(serverDeps{platformURL: platformURL, hostname: "ip-10-0-7-4.internal-test",
		oauth: newOAuthServer(newMemoryStore(), plaintextCrypter{})})
}

func mcpPost(h http.Handler, token string, body io.Reader, contentLength int64, mod func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/mcp", body)
	req.ContentLength = contentLength
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if mod != nil {
		mod(req)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func mcpPostString(h http.Handler, token, body string) *httptest.ResponseRecorder {
	return mcpPost(h, token, strings.NewReader(body), int64(len(body)), nil)
}

// zeros is n bytes that are never held in memory by the test.
func zeros(n int64) io.Reader { return io.LimitReader(zeroReader{}, n) }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '0'
	}
	return len(p), nil
}

// countingReader counts what the server actually read from the body.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// A body over the cap is refused with 413 before any of it is read, for a
// made-up credential and for a real one that cannot use sandboxes.
func TestOversizedMCPBodyIsRefusedUnread(t *testing.T) {
	platform, _ := edgePlatform(t)
	h := edgeHandler(platform.URL)
	for name, token := range map[string]string{
		"a made-up bp_ token":   edgePlainToken,
		"a made-up session":     "cccccccccccccccccccccccccccccccccccccccc",
		"a string with no form": "not-a-token",
	} {
		for _, size := range []int64{mcpBodyLimit + 1, 12 << 20, 20 << 20} {
			body := &countingReader{r: zeros(size)}
			w := mcpPost(h, token, body, size, nil)
			if w.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("%s, %d bytes: status %d, want 413", name, size, w.Code)
			}
			if got := body.n.Load(); got != 0 {
				t.Errorf("%s, %d bytes: %d bytes were read before the refusal", name, size, got)
			}
			var msg struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(w.Body.Bytes(), &msg) != nil || !strings.Contains(msg.Error.Message, "limit") {
				t.Errorf("%s: the 413 does not say why: %s", name, w.Body.String())
			}
		}
	}
	// Even a credential that may use sandboxes has a ceiling.
	body := &countingReader{r: zeros(20 << 20)}
	if w := mcpPost(h, edgeSandboxToken, body, 20<<20, nil); w.Code != http.StatusRequestEntityTooLarge || body.n.Load() != 0 {
		t.Errorf("20 MB with a sandbox credential: status %d after reading %d bytes", w.Code, body.n.Load())
	}
	// The service still answers afterwards.
	if w := mcpPostString(h, edgePlainToken, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); w.Code != http.StatusOK {
		t.Errorf("tools/list after the refusals: %d", w.Code)
	}
}

// A body that does not declare its length is cut off at the cap while it is
// read, and the answer is still 413.
func TestUndeclaredLengthBodyIsCutAtTheCap(t *testing.T) {
	platform, _ := edgePlatform(t)
	h := edgeHandler(platform.URL)
	body := &countingReader{r: zeros(12 << 20)}
	w := mcpPost(h, edgePlainToken, body, -1, nil)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413: %s", w.Code, w.Body.String())
	}
	if got := body.n.Load(); got > mcpBodyLimit+(64<<10) {
		t.Errorf("%d bytes were read of a body capped at %d", got, mcpBodyLimit)
	}
	if !strings.Contains(w.Body.String(), "limit") || strings.Contains(w.Body.String(), "failed to read body") {
		t.Errorf("body: %s", w.Body.String())
	}
}

// write_file's 10 MB still goes through for a credential that may use
// sandboxes, and reaches the Platform API whole.
func TestLargeWriteFileStillWorksForASandboxCredential(t *testing.T) {
	platform, calls := edgePlatform(t)
	h := edgeHandler(platform.URL)
	content := strings.Repeat("x", 10<<20)
	args, _ := json.Marshal(map[string]any{"sandbox_id": edgeSandboxID, "path": "/root/big.txt", "content": content})
	rpc := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"write_file","arguments":` + string(args) + `}}`
	w := mcpPostString(h, edgeSandboxToken, rpc)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"isError":true`) {
		t.Fatalf("status %d: %.300s", w.Code, w.Body.String())
	}
	var put *edgeCall
	for _, c := range calls() {
		if c.method == http.MethodPut {
			c := c
			put = &c
		}
	}
	if put == nil || put.bytes != 10<<20 {
		t.Fatalf("the file did not reach the API whole: %+v", put)
	}
	// The same body from a credential that cannot use sandboxes is refused.
	if w := mcpPostString(h, edgePlainToken, rpc); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("the same body without sandboxes: status %d, want 413", w.Code)
	}
}

// Only so many large bodies are held at once; one more is asked to retry and
// none of it is read.
func TestLargeBodiesAreCappedInFlight(t *testing.T) {
	platform, _ := edgePlatform(t)
	limits := newEdgeLimits(func(string) string { return "" })
	limits.slotWait = 20 * time.Millisecond
	release := make(chan struct{})
	var inFlight sync.WaitGroup
	entered := make(chan struct{}, mcpLargeBodySlots+1)
	h := limits.guardMCP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}), func(r *http.Request, token string) bool {
		return mcpserver.NewClient(platform.URL, token).SandboxesVisible(r.Context(), mcpserver.Options{})
	})
	for i := 0; i < mcpLargeBodySlots; i++ {
		inFlight.Add(1)
		go func() {
			defer inFlight.Done()
			mcpPost(h, edgeSandboxToken, zeros(2<<20), 2<<20, nil)
		}()
	}
	for i := 0; i < mcpLargeBodySlots; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the large requests did not start")
		}
	}
	body := &countingReader{r: zeros(2 << 20)}
	w := mcpPost(h, edgeSandboxToken, body, 2<<20, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || body.n.Load() != 0 {
		t.Errorf("one large body too many: status %d, Retry-After %q, %d bytes read", w.Code, w.Header().Get("Retry-After"), body.n.Load())
	}
	// A small request is not held up by them.
	done := make(chan int, 1)
	go func() {
		small := limits.guardMCP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			func(*http.Request, string) bool { return true })
		done <- mcpPostString(small, edgeSandboxToken, `{"jsonrpc":"2.0","id":1,"method":"ping"}`).Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Errorf("a small request while large ones are in flight: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Error("a small request waited for the large ones")
	}
	close(release)
	inFlight.Wait()
	// The slots come back.
	h2 := limits.guardMCP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		func(*http.Request, string) bool { return true })
	if w := mcpPost(h2, edgeSandboxToken, zeros(2<<20), 2<<20, nil); w.Code != http.StatusOK {
		t.Errorf("after the large requests finished: %d", w.Code)
	}
}

// Between the small cap and 1 MB (a script for run_command, a source file):
// read for a credential that may use sandboxes, refused unread for any other,
// and bounded in flight. A request that finds no slot waits for one, without
// its body being read, and takes it when one frees up.
func TestMediumBodiesNeedASandboxCredentialAndASlot(t *testing.T) {
	platform, calls := edgePlatform(t)
	h := edgeHandler(platform.URL)
	script := strings.Repeat("echo line\n", 20000) // about 200 KB
	args, _ := json.Marshal(map[string]any{"sandbox_id": edgeSandboxID, "command": script})
	rpc := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"run_command","arguments":` + string(args) + `}}`
	if len(rpc) <= mcpBodyLimit || len(rpc) > mcpMediumBodyLimit {
		t.Fatalf("the test body is %d bytes, not in the medium tier", len(rpc))
	}
	if w := mcpPostString(h, edgeSandboxToken, rpc); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"isError":true`) {
		t.Fatalf("a 200 KB run_command with a sandbox credential: %d %.200s", w.Code, w.Body.String())
	}
	reached := false
	for _, c := range calls() {
		if strings.HasSuffix(c.path, "/exec") && c.bytes > 200<<10 {
			reached = true
		}
	}
	if !reached {
		t.Error("the command did not reach the API whole")
	}
	body := &countingReader{r: strings.NewReader(rpc)}
	if w := mcpPost(h, edgePlainToken, body, int64(len(rpc)), nil); w.Code != http.StatusRequestEntityTooLarge || body.n.Load() != 0 {
		t.Errorf("the same body without sandboxes: status %d after reading %d bytes", w.Code, body.n.Load())
	}

	limits := newEdgeLimits(func(string) string { return "" })
	limits.slotWait = 30 * time.Millisecond
	release := make(chan struct{})
	entered := make(chan struct{}, mcpMediumBodySlots+2)
	guarded := limits.guardMCP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}), func(*http.Request, string) bool { return true })
	var wg sync.WaitGroup
	for i := 0; i < mcpMediumBodySlots; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); mcpPost(guarded, edgeSandboxToken, zeros(200<<10), 200<<10, nil) }()
	}
	for i := 0; i < mcpMediumBodySlots; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the medium requests did not start")
		}
	}
	extra := &countingReader{r: zeros(200 << 10)}
	if w := mcpPost(guarded, edgeSandboxToken, extra, 200<<10, nil); w.Code != http.StatusTooManyRequests || extra.n.Load() != 0 {
		t.Errorf("one medium body too many: status %d, %d bytes read", w.Code, extra.n.Load())
	}
	// The large tier has its own slots: medium bodies do not use them up.
	if len(limits.largeBodies) != 0 {
		t.Error("medium bodies took large slots")
	}
	// A waiter gets the slot the moment one is released.
	limits.slotWait = 5 * time.Second
	waited := make(chan int, 1)
	go func() { waited <- mcpPost(guarded, edgeSandboxToken, zeros(200<<10), 200<<10, nil).Code }()
	time.Sleep(50 * time.Millisecond)
	close(release)
	select {
	case code := <-waited:
		if code != http.StatusOK {
			t.Errorf("a request that waited for a slot: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Error("a waiting request never got the released slot")
	}
	wg.Wait()
}

// Requests with no credential are challenged up to the rate, then told to
// slow down; other addresses are not affected.
func TestUnauthenticatedMCPBurstIsRateLimited(t *testing.T) {
	h := edgeHandler(mcpserver.DefaultPlatformURL)
	from := func(ip string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.9, "+ip) }
	}
	codes := map[int]int{}
	var last *httptest.ResponseRecorder
	for i := 0; i < mcpUnauthenticatedPerIP+15; i++ {
		last = mcpPost(h, "", strings.NewReader(`{}`), 2, from("203.0.113.7"))
		codes[last.Code]++
	}
	if codes[http.StatusUnauthorized] != mcpUnauthenticatedPerIP || codes[http.StatusTooManyRequests] != 15 {
		t.Fatalf("status counts %v, want %d challenges then 15 refusals", codes, mcpUnauthenticatedPerIP)
	}
	if last.Header().Get("Retry-After") == "" {
		t.Error("the 429 carries no Retry-After")
	}
	if w := mcpPost(h, "", strings.NewReader(`{}`), 2, from("203.0.113.8")); w.Code != http.StatusUnauthorized {
		t.Errorf("another address was limited too: %d", w.Code)
	}
	// The first address still reaches everything that is not rate limited.
	req := httptest.NewRequest("GET", healthPath, nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("/health for a limited address: %d", w.Code)
	}
}

func TestMCPIsRateLimitedPerCredentialAndPerAddress(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	never := func(*http.Request, string) bool { return false }
	get := func(h http.Handler, token, ip string) int {
		req := httptest.NewRequest("GET", "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Forwarded-For", ip)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}

	limits := newEdgeLimits(func(string) string { return "" })
	h := limits.guardMCP(ok, never)
	for i := 0; i < mcpPerToken; i++ {
		// One credential from many addresses.
		if code := get(h, "tok-a", "203.0.113."+string(rune('0'+i%10))); code != http.StatusOK {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code := get(h, "tok-a", "203.0.113.200"); code != http.StatusTooManyRequests {
		t.Errorf("a credential over its rate: %d", code)
	}
	if code := get(h, "tok-b", "203.0.113.201"); code != http.StatusOK {
		t.Errorf("another credential was limited too: %d", code)
	}

	limits = newEdgeLimits(func(string) string { return "" })
	h = limits.guardMCP(ok, never)
	for i := 0; i < mcpPerIP; i++ {
		// One address, a new made-up credential every time.
		if code := get(h, "tok-"+time.Duration(i).String(), "203.0.113.50"); code != http.StatusOK {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code := get(h, "tok-fresh", "203.0.113.50"); code != http.StatusTooManyRequests {
		t.Errorf("an address over its rate: %d", code)
	}

	// The switch turns the rates off and leaves the body cap on.
	limits = newEdgeLimits(func(k string) string {
		if k == envEdgeLimits {
			return "off"
		}
		return ""
	})
	h = limits.guardMCP(ok, never)
	for i := 0; i < mcpPerToken+50; i++ {
		if code := get(h, "tok-a", "203.0.113.50"); code != http.StatusOK {
			t.Fatalf("rates off, request %d: %d", i, code)
		}
	}
	if w := mcpPost(h, "tok-a", zeros(2<<20), 2<<20, nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("rates off: the body cap went with them (%d)", w.Code)
	}
}

func TestOAuthEndpointsAreRateLimitedPerAddress(t *testing.T) {
	h := edgeHandler(mcpserver.DefaultPlatformURL)
	do := func(method, path, body, ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.Header.Set("X-Forwarded-For", ip)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, tc := range []struct {
		method, path, body string
		limit              int
	}{
		{"GET", "/oauth/authorize?response_type=code", "", oauthAuthorizePerIP},
		{"POST", "/oauth/token", "grant_type=refresh_token&refresh_token=x", oauthTokenPerIP},
		{"POST", "/oauth/revoke", "token=x", oauthOtherPerIP},
	} {
		limited := 0
		var last *httptest.ResponseRecorder
		for i := 0; i < tc.limit+5; i++ {
			last = do(tc.method, tc.path, tc.body, "203.0.113.77")
			if last.Code == http.StatusTooManyRequests {
				limited++
			}
		}
		if limited != 5 {
			t.Errorf("%s %s: %d refusals after %d requests, want 5", tc.method, tc.path, limited, tc.limit+5)
		}
		if last.Header().Get("Retry-After") == "" || !strings.Contains(last.Body.String(), "temporarily_unavailable") {
			t.Errorf("%s %s: refusal %v %s", tc.method, tc.path, last.Header(), last.Body.String())
		}
		if w := do(tc.method, tc.path, tc.body, "203.0.113.78"); w.Code == http.StatusTooManyRequests {
			t.Errorf("%s %s: another address was limited too", tc.method, tc.path)
		}
	}
	// Registration keeps its own limit.
	limited := 0
	for i := 0; i < registerRateLimit+3; i++ {
		req := httptest.NewRequest("POST", "/oauth/register", strings.NewReader(`{"redirect_uris":["https://app.example/cb"]}`))
		req.Header.Set("X-Forwarded-For", "203.0.113.79")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 3 {
		t.Errorf("register: %d refusals, want 3", limited)
	}
}

func TestOAuthFormBodiesAreCapped(t *testing.T) {
	h := edgeHandler(mcpserver.DefaultPlatformURL)
	big := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {strings.Repeat("x", oauthBodyLimit)}}.Encode()
	for _, declared := range []bool{true, false} {
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(big))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if !declared {
			req.ContentLength = -1
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusRequestEntityTooLarge && w.Code != http.StatusBadRequest {
			t.Errorf("declared=%t: an oversized form got %d", declared, w.Code)
		}
		if declared && w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("a declared oversized form got %d, want 413", w.Code)
		}
	}
}

// /health says the process is up and nothing about where it runs, and every
// response tells browsers to stay on HTTPS.
func TestHealthNamesNoHostAndHSTSIsSet(t *testing.T) {
	h := edgeHandler(mcpserver.DefaultPlatformURL)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", healthPath, nil))
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("/health: %d %s", w.Code, w.Body.String())
	}
	dump := w.Body.String()
	for k, v := range w.Header() {
		dump += "\n" + k + ": " + strings.Join(v, ",")
	}
	for _, leak := range []string{"ip-10-0-7-4", "internal-test", "X-Instance-Id", "instance"} {
		if strings.Contains(dump, leak) {
			t.Errorf("/health still carries %q:\n%s", leak, dump)
		}
	}
	for _, path := range []string{healthPath, "/", wellKnownOAuth, "/mcp", "/nope"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if got := w.Header().Get("Strict-Transport-Security"); !strings.HasPrefix(got, "max-age=31536000") {
			t.Errorf("GET %s: Strict-Transport-Security %q", path, got)
		}
	}
}

func TestServerHasReadDeadlinesAndHeaderCap(t *testing.T) {
	srv := newHTTPServer(":0", http.NotFoundHandler())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Errorf("a read deadline is missing: header %v, request %v, idle %v", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes <= 0 || srv.MaxHeaderBytes > 1<<20 {
		t.Errorf("MaxHeaderBytes %d", srv.MaxHeaderBytes)
	}
	if srv.WriteTimeout != 0 {
		t.Error("a write deadline would cut off a tool call that streams its answer")
	}
}

// A real listener: a client that stops sending its body is cut off by the
// read deadline instead of holding the connection.
func TestStalledBodyIsCutOffByTheReadDeadline(t *testing.T) {
	platform, _ := edgePlatform(t)
	srv := httptest.NewUnstartedServer(edgeHandler(platform.URL))
	srv.Config.ReadTimeout = 300 * time.Millisecond
	srv.Start()
	defer srv.Close()

	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/mcp", pr)
	req.ContentLength = 4096
	req.Header.Set("Authorization", "Bearer "+edgePlainToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	go func() { _, _ = pw.Write([]byte(`{"jsonrpc":"2.0",`)) }() // and then nothing
	start := time.Now()
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("a stalled body was answered 200")
		}
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Errorf("the stalled request was held for %v", waited)
	}
}

// The request's JSON-RPC id reaches the tool handler, so a repeat of the same
// create_sandbox call sends the same Idempotency-Key, and a value a client
// puts in the internal header itself is ignored.
func TestRepeatedCreateSandboxCallSendsOneKey(t *testing.T) {
	platform, calls := edgePlatform(t)
	h := edgeHandler(platform.URL)
	create := func(id, session, forged string) {
		body := `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"create_sandbox","arguments":{"name":"x"}}}`
		w := mcpPost(h, edgeSandboxToken, strings.NewReader(body), int64(len(body)), func(r *http.Request) {
			if session != "" {
				r.Header.Set("Mcp-Session-Id", session)
			}
			if forged != "" {
				r.Header.Set(mcpserver.RequestIDHeader, forged)
			}
		})
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"isError":true`) {
			t.Fatalf("create: %d %s", w.Code, w.Body.String())
		}
	}
	create("11", "session-a", "")
	create("11", "session-a", "")
	create("12", "session-a", "")
	create("12", "session-a", "11") // a forged header must not turn 12 into 11
	create(`"11"`, "session-a", "") // a string id is not the number
	create("11", "session-b", "")   // another client, same token, same id
	create("11", "", "")            // no session id: never a shared key
	create("11", "", "")
	var keys []string
	for _, c := range calls() {
		if c.method == http.MethodPost && c.path == "/api/v1/sandboxes" {
			keys = append(keys, c.idem)
		}
	}
	if len(keys) != 8 {
		t.Fatalf("%d creates reached the API", len(keys))
	}
	if keys[0] == "" || keys[0] != keys[1] {
		t.Errorf("the same call sent two keys: %q %q", keys[0], keys[1])
	}
	if keys[3] != keys[2] {
		t.Errorf("a forged request id header changed the key: %q %q", keys[2], keys[3])
	}
	distinct := map[string]bool{}
	for _, i := range []int{0, 2, 4, 5, 6, 7} {
		if keys[i] == "" || distinct[keys[i]] {
			t.Errorf("call %d shares a key with a different call: %q", i, keys)
		}
		distinct[keys[i]] = true
	}
}

func TestPeekRequestID(t *testing.T) {
	for body, want := range map[string]string{
		`{"jsonrpc":"2.0","id":7,"method":"tools/call"}`:     "7",
		`{"jsonrpc":"2.0","id":"abc","method":"tools/call"}`: `"abc"`,
		`{"jsonrpc":"2.0","method":"notifications/x"}`:       "",
		`{"jsonrpc":"2.0","id":null,"method":"x"}`:           "",
		`[{"jsonrpc":"2.0","id":1,"method":"x"}]`:            "",
		`not json`: "",
		``:         "",
		`{"id":"` + strings.Repeat("x", 200) + `"}`: "",
	} {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
		if got := peekRequestID(req); got != want {
			t.Errorf("%.40s: got %q, want %q", body, got, want)
		}
		rest, _ := io.ReadAll(req.Body)
		if string(rest) != body {
			t.Errorf("%.40s: the body was not put back whole", body)
		}
	}
}

// What the edge writes to the log never includes a credential, even one sent
// in a shape that is not a credential header at all.
func TestEdgeLogsCarryNoCredential(t *testing.T) {
	platform, _ := edgePlatform(t)
	h := edgeHandler(platform.URL)
	var buf bytes.Buffer
	saved := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(saved) })

	const secret = "bp_dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	for _, header := range []string{"Bearer " + secret, secret + " trailing", secret, "Basic " + secret} {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Authorization", header)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	mcpPost(h, secret, zeros(2<<20), 2<<20, nil)
	if logged := buf.String(); strings.Contains(logged, secret) || strings.Contains(logged, secret[3:]) {
		t.Errorf("the log carries the credential:\n%s", logged)
	} else if !strings.Contains(logged, "/mcp") {
		t.Fatalf("nothing was logged; the check is vacuous:\n%s", logged)
	}
}

func TestWindowCounter(t *testing.T) {
	now := time.Unix(1796817600, 0)
	wc := newWindowCounter(3, time.Minute)
	wc.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _, _ := wc.allow("a"); !ok {
			t.Fatalf("request %d refused", i)
		}
	}
	ok, first, retry := wc.allow("a")
	if ok || !first || retry <= 0 || retry > time.Minute {
		t.Fatalf("the fourth: ok=%t first=%t retry=%v", ok, first, retry)
	}
	if ok, first, _ := wc.allow("a"); ok || first {
		t.Fatalf("the fifth: ok=%t first=%t", ok, first)
	}
	if ok, _, _ := wc.allow("b"); !ok {
		t.Fatal("another key was refused")
	}
	now = now.Add(time.Minute + time.Second)
	if ok, _, _ := wc.allow("a"); !ok {
		t.Fatal("still refused after the window")
	}
	if _, kept := wc.m["b"]; kept {
		t.Error("an expired key was not swept")
	}
	// over and add: the probe budget.
	g := probeGate{wc: newWindowCounter(2, time.Minute), ip: "203.0.113.1"}
	if !g.Allow() {
		t.Fatal("a fresh address is over budget")
	}
	g.Refused()
	g.Refused()
	if g.Allow() {
		t.Fatal("an address with its budget spent is still allowed")
	}
	if !(probeGate{wc: g.wc, ip: "203.0.113.2"}).Allow() {
		t.Fatal("one address's refusals counted against another")
	}
	// Bounded under a spray of keys.
	spray := newWindowCounter(1, time.Hour)
	for i := 0; i < edgeMaxKeys+10; i++ {
		spray.allow(time.Duration(i).String())
	}
	if len(spray.m) > edgeMaxKeys {
		t.Errorf("%d keys held, bound is %d", len(spray.m), edgeMaxKeys)
	}
}
