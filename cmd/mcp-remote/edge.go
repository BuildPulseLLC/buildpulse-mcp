package main

// Request limits at the edge of the hosted server.
//
// /mcp is reachable by anyone and hands its body to the SDK, which reads all
// of it into memory. The OAuth endpoints are unauthenticated by design. This
// file bounds what one caller can make the process do:
//
//   - a cap on the request body: small for every request, larger only for a
//     credential the Platform API has confirmed may use sandboxes (the tools
//     with large arguments are write_file and run_command);
//   - a cap on how many larger bodies are held at once;
//   - a read deadline per request;
//   - request rates per client address and per credential.
//
// All of it is per task and in memory, like the registration limiter in
// register_guard.go: the service runs a small number of tasks, so the
// effective ceiling is the limit times the task count. A shared limit at the
// load balancer is the layer above this one.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BuildPulseLLC/buildpulse-mcp/internal/mcpserver"
)

const (
	// mcpBodyLimit is the most an MCP request may carry unless its
	// credential may use sandboxes. Every read-only tool call is a few
	// hundred bytes. It is deliberately small: a body is held in memory as it
	// arrives, so this times the number of requests one caller may have open
	// is what a caller with a made-up token can make a task hold.
	mcpBodyLimit = 64 << 10
	// mcpMediumBodyLimit and mcpLargeBodyLimit are the caps for a credential
	// that may use sandboxes. Medium covers a script passed to run_command
	// or an ordinary source file; large covers write_file's 10 MB, which is
	// under 14 MB as base64 inside the JSON-RPC envelope.
	mcpMediumBodyLimit = 1 << 20
	mcpLargeBodyLimit  = 16 << 20
	// How many medium and large bodies one task holds at once. A body is
	// copied several times on its way to the tool (the transport, the JSON
	// decoder, the schema check, the base64 decoder): a 10 MB write_file
	// peaks at roughly 110 MB of heap, measured. Two of those, plus the
	// medium ones, stay inside a 512 MB task; four did not.
	mcpMediumBodySlots = 8
	mcpLargeBodySlots  = 2
	// mcpSlotWait is how long a request waits for a slot before it is asked
	// to retry. Its body is not read while it waits.
	mcpSlotWait = 5 * time.Second
	// How long a medium or large body may take to arrive, from the moment
	// it has its slot. Small requests keep the server's own read timeout.
	mcpMediumBodyRead = 15 * time.Second
	mcpLargeBodyRead  = 60 * time.Second
	// rpcPeekLimit is the largest body whose JSON-RPC id is read and handed
	// to the tool handlers (mcpserver.RequestIDHeader): what makes a repeat
	// of a create_sandbox call recognisable as one.
	rpcPeekLimit = mcpBodyLimit
	// oauthBodyLimit caps the form bodies of the OAuth endpoints.
	oauthBodyLimit = 64 << 10

	edgeWindow = time.Minute
	// Requests to /mcp that carry no usable Authorization header. A client
	// makes one or two of these to discover that it has to sign in.
	mcpUnauthenticatedPerIP = 60
	// Requests to /mcp with a credential, per client address. Generous:
	// hosted connectors send many users' requests from a few addresses.
	mcpPerIP = 1200
	// Requests to /mcp per credential. The tools themselves allow 120 calls
	// a minute; the rest is initialize, notifications and listings.
	mcpPerToken = 600
	// The OAuth endpoints, per client address.
	oauthAuthorizePerIP = 30
	oauthTokenPerIP     = 120
	oauthOtherPerIP     = 60

	// A client address may cause this many sandbox probes that the Platform
	// API answers 401 per probeWindow; after that, credentials never seen
	// working are not asked about until the window ends.
	probeRefusalsPerIP = 30
	probeWindow        = 10 * time.Minute

	edgeMaxKeys = 50000

	envEdgeLimits = "MCP_EDGE_RATE_LIMITS"
)

// windowCounter is a fixed-window counter per key. Expired keys are swept at
// most once per window, not on every call, so a spray of distinct keys costs
// one map write each.
type windowCounter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	m      map[string]*windowCount
	sweep  time.Time
	now    func() time.Time
}

type windowCount struct {
	n     int
	reset time.Time
}

func newWindowCounter(limit int, window time.Duration) *windowCounter {
	return &windowCounter{limit: limit, window: window, m: map[string]*windowCount{}, now: time.Now}
}

// bucket returns key's live count, creating or restarting it. Caller holds mu.
func (wc *windowCounter) bucket(key string, now time.Time) *windowCount {
	if now.After(wc.sweep) {
		for k, b := range wc.m {
			if now.After(b.reset) {
				delete(wc.m, k)
			}
		}
		wc.sweep = now.Add(wc.window)
	}
	b, ok := wc.m[key]
	if ok && !now.After(b.reset) {
		return b
	}
	if !ok && len(wc.m) >= edgeMaxKeys {
		// Full of live keys: start over rather than grow without bound.
		wc.m = map[string]*windowCount{}
	}
	b = &windowCount{reset: now.Add(wc.window)}
	wc.m[key] = b
	return b
}

// allow counts one request for key. ok is false once the key is over its
// limit; first is true for the one request that crossed it (the one to log).
// retry is how long until the window ends.
func (wc *windowCounter) allow(key string) (ok, first bool, retry time.Duration) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	now := wc.now()
	b := wc.bucket(key, now)
	b.n++
	return b.n <= wc.limit, b.n == wc.limit+1, b.reset.Sub(now)
}

// over reports whether key has used up its limit, without counting.
func (wc *windowCounter) over(key string) bool {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	return wc.bucket(key, wc.now()).n >= wc.limit
}

// add counts one event for key.
func (wc *windowCounter) add(key string) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	wc.bucket(key, wc.now()).n++
}

// edgeLimits is the per-process state of everything in this file.
type edgeLimits struct {
	// ratesOff turns the request-rate limits off (MCP_EDGE_RATE_LIMITS=off).
	// The body caps and the probe budget stay on.
	ratesOff bool

	mcpUnauth, mcpIP, mcpToken             *windowCounter
	oauthAuthorize, oauthToken, oauthOther *windowCounter
	probeRefusals                          *windowCounter

	mediumBodies, largeBodies chan struct{}
	// slotWait is mcpSlotWait; a field so a test need not wait it out.
	slotWait time.Duration
}

func newEdgeLimits(getenv func(string) string) *edgeLimits {
	return &edgeLimits{
		ratesOff:       strings.EqualFold(strings.TrimSpace(getenv(envEdgeLimits)), "off"),
		mcpUnauth:      newWindowCounter(mcpUnauthenticatedPerIP, edgeWindow),
		mcpIP:          newWindowCounter(mcpPerIP, edgeWindow),
		mcpToken:       newWindowCounter(mcpPerToken, edgeWindow),
		oauthAuthorize: newWindowCounter(oauthAuthorizePerIP, edgeWindow),
		oauthToken:     newWindowCounter(oauthTokenPerIP, edgeWindow),
		oauthOther:     newWindowCounter(oauthOtherPerIP, edgeWindow),
		probeRefusals:  newWindowCounter(probeRefusalsPerIP, probeWindow),
		mediumBodies:   make(chan struct{}, mcpMediumBodySlots),
		largeBodies:    make(chan struct{}, mcpLargeBodySlots),
		slotWait:       mcpSlotWait,
	}
}

// rate counts one request against wc and answers 429 when key is over.
func (e *edgeLimits) rate(w http.ResponseWriter, wc *windowCounter, what, key, ip string) bool {
	if e.ratesOff {
		return true
	}
	ok, first, retry := wc.allow(key)
	if ok {
		return true
	}
	if first {
		// Once per key per window: a flood must not become a flood of logs.
		log.Printf("rate limited: %s ip=%s (further refusals in this window are not logged)", what, ip)
	}
	tooManyRequests(w, retry)
	return false
}

func tooManyRequests(w http.ResponseWriter, retry time.Duration) {
	secs := int(retry/time.Second) + 1
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error": map[string]any{
			"code":    -32029,
			"message": "too many requests; retry after " + strconv.Itoa(secs) + " seconds",
		},
	})
}

func writeTooLarge(w http.ResponseWriter, limit int64) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Del("Content-Length")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error": map[string]any{
			"code":    -32600,
			"message": "request body is over the " + strconv.FormatInt(limit>>10, 10) + " KB limit for this request",
		},
	})
}

// tokenKey identifies a credential in a limiter map without holding it.
func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:12])
}

// probeGate is the per-request mcpserver.ProbeGate: the refusal budget of one
// client address.
type probeGate struct {
	wc *windowCounter
	ip string
}

func (g probeGate) Allow() bool { return !g.wc.over(g.ip) }
func (g probeGate) Refused()    { g.wc.add(g.ip) }

func (e *edgeLimits) probeGate(r *http.Request) mcpserver.ProbeGate {
	return probeGate{wc: e.probeRefusals, ip: clientIP(r)}
}

// readDeadliner is the part of http.ResponseController this file uses. The
// logging middleware wraps the ResponseWriter, so the controller for the
// connection is captured before that and carried in the request context.
type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

type readDeadlineKey struct{}

// withReadDeadlineControl goes outermost in the chain, where the
// ResponseWriter is still the server's own.
func withReadDeadlineControl(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), readDeadlineKey{}, readDeadliner(http.NewResponseController(w)))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extendReadDeadline(r *http.Request, d time.Duration) {
	if rc, ok := r.Context().Value(readDeadlineKey{}).(readDeadliner); ok {
		// Not supported on every ResponseWriter (a test recorder); the
		// server's own read timeout then stands.
		_ = rc.SetReadDeadline(time.Now().Add(d))
	}
}

// guardMCP is the limit layer in front of /mcp. It wraps requireBearer, so a
// request without a usable Authorization header is still answered with the
// 401 challenge, up to the unauthenticated rate.
//
// mayUseSandboxes says whether the request's credential may use the sandbox
// tools; it is the cached probe the tool list itself is built from, so asking
// here costs nothing extra.
func (e *edgeLimits) guardMCP(next http.Handler, mayUseSandboxes func(*http.Request, string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		// The id is ours to set (below); a client never chooses it.
		r.Header.Del(mcpserver.RequestIDHeader)

		token, err := extractToken(r.Header.Get("Authorization"))
		if err != nil {
			if !e.rate(w, e.mcpUnauth, "mcp unauthenticated", ip, ip) {
				return
			}
			next.ServeHTTP(w, r) // requireBearer answers 401 without reading the body
			return
		}
		if !e.rate(w, e.mcpIP, "mcp per address", ip, ip) || !e.rate(w, e.mcpToken, "mcp per credential", tokenKey(token), ip) {
			return
		}
		if r.Method != http.MethodPost || r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}

		// Body cap. Anything over the small cap is only read for a credential
		// that may use sandboxes, and then only while a slot is free; a body
		// with no declared length is capped the same way while it is read.
		limit := int64(mcpBodyLimit)
		var slots chan struct{}
		read := time.Duration(0)
		if (r.ContentLength > mcpBodyLimit || r.ContentLength < 0) && mayUseSandboxes(r, token) {
			if r.ContentLength >= 0 && r.ContentLength <= mcpMediumBodyLimit {
				limit, slots, read = mcpMediumBodyLimit, e.mediumBodies, mcpMediumBodyRead
			} else {
				limit, slots, read = mcpLargeBodyLimit, e.largeBodies, mcpLargeBodyRead
			}
		}
		if r.ContentLength > limit {
			log.Printf("mcp: refused a %d byte body (limit %d) ip=%s", r.ContentLength, limit, ip)
			writeTooLarge(w, limit)
			return
		}
		if slots != nil {
			if !e.acquire(r.Context(), slots) {
				log.Printf("mcp: no slot for a %d byte body within %s; asked ip=%s to retry", r.ContentLength, e.slotWait, ip)
				tooManyRequests(w, time.Second)
				return
			}
			defer func() { <-slots }()
			// The wait for the slot came out of the server's read timeout;
			// the body gets its own from here.
			extendReadDeadline(r, read)
		}

		body := &cappedBody{rc: http.MaxBytesReader(w, r.Body, limit)}
		r.Body = body
		if r.ContentLength >= 0 && r.ContentLength <= rpcPeekLimit {
			if id := peekRequestID(r); id != "" {
				r.Header.Set(mcpserver.RequestIDHeader, id)
			}
		}
		next.ServeHTTP(&tooLargeWriter{ResponseWriter: w, body: body, limit: limit}, r)
	})
}

// acquire takes a slot, waiting up to slotWait for one. Nothing of the body
// is read while it waits.
func (e *edgeLimits) acquire(ctx context.Context, slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(e.slotWait)
	defer t.Stop()
	select {
	case slots <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// cappedBody remembers that the cap was hit, so the answer can say so.
type cappedBody struct {
	rc       io.ReadCloser
	exceeded atomic.Bool
}

func (b *cappedBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		b.exceeded.Store(true)
	}
	return n, err
}

func (b *cappedBody) Close() error { return b.rc.Close() }

// tooLargeWriter turns whatever the transport answers to a body that hit the
// cap (it only knows the read failed) into 413 with a reason.
type tooLargeWriter struct {
	http.ResponseWriter
	body     *cappedBody
	limit    int64
	wrote    bool
	replaced bool
}

func (t *tooLargeWriter) WriteHeader(code int) {
	if t.wrote {
		return
	}
	t.wrote = true
	if t.body.exceeded.Load() {
		t.replaced = true
		writeTooLarge(t.ResponseWriter, t.limit)
		return
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *tooLargeWriter) Write(p []byte) (int, error) {
	if !t.wrote {
		t.WriteHeader(http.StatusOK)
	}
	if t.replaced {
		return len(p), nil
	}
	return t.ResponseWriter.Write(p)
}

func (t *tooLargeWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// peekRequestID reads a small body, puts it back, and returns the JSON-RPC id
// of the single request in it as text ("" for a notification, a batch or
// anything that does not parse). Only called for bodies up to rpcPeekLimit.
func peekRequestID(r *http.Request) string {
	raw, err := io.ReadAll(r.Body)
	// Put back exactly what was read; an error (the cap, a broken upload)
	// is the transport's to report when it reads the rest.
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), r.Body), r.Body}
	if err != nil {
		return ""
	}
	var msg struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(raw, &msg) != nil {
		return ""
	}
	id := strings.TrimSpace(string(msg.ID))
	if id == "" || id == "null" || len(id) > 128 {
		return ""
	}
	return id
}

// guardOAuth caps the body of an OAuth endpoint and rates it per client
// address.
func (e *edgeLimits) guardOAuth(wc *windowCounter, what string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if !e.ratesOff {
			ok, first, retry := wc.allow(ip)
			if !ok {
				if first {
					log.Printf("rate limited: %s ip=%s (further refusals in this window are not logged)", what, ip)
				}
				w.Header().Set("Retry-After", strconv.Itoa(int(retry/time.Second)+1))
				oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many requests from this address; try again shortly")
				return
			}
		}
		if r.ContentLength > oauthBodyLimit {
			oauthError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body is too large")
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, oauthBodyLimit)
		}
		next(w, r)
	})
}

// withHSTS tells browsers to only ever use HTTPS for this host. The service
// is only reachable over TLS (the load balancer redirects plain HTTP), so the
// header is sent on every response.
func withHSTS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

// newHTTPServer is the listener's configuration: header and whole-request
// read deadlines, a header size cap, and no write deadline because Streamable
// HTTP keeps a response open for as long as a tool runs.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// The whole request, body included. guardMCP extends it for the one
		// kind of request that is allowed a large body.
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 0,
		IdleTimeout:  60 * time.Second,
		// The load balancer in front caps a request's headers at 64 KB.
		MaxHeaderBytes: 128 << 10,
	}
}
