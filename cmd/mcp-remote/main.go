// Command mcp-remote is the BuildPulse Model Context Protocol server
// over Streamable HTTP. It is the hosted variant of cmd/mcp, deployed
// at https://mcp.buildpulse.io for clients that can't spawn local
// stdio servers — Claude.ai web, Claude Desktop integrations panel,
// ChatGPT Connectors, etc.
//
// Authentication is per-session: the Streamable HTTP client supplies
// an Authorization header (`Bearer <token>` or `token <token>`) on
// every MCP request, and the server builds a request-scoped MCP
// server bound to that token. The token is the same BuildPulse API
// token that authenticates against platform-api, so customer
// integrations work without provisioning a second credential.
//
// Two API token shapes are accepted (both validated server-side by
// platform-api, so we don't second-guess here):
//   - `bp_<64-hex>` — current format minted by web-client.
//   - `<40-hex>`    — legacy Rails-era format; still works.
//
// OAuth-minted mcpSession tokens (issued by /oauth/token) are a third,
// orthogonal credential — they happen to also be 40-hex, but that's an
// implementation detail of the OAuth flow, not a constraint on the
// caller's chosen API token.
//
// OAuth 2.1 (PKCE + dynamic client registration, delegating to Cognito
// Hosted UI) is served from the /oauth/* routes — see oauth.go.
//
// Besides the MCP transport the binary also serves a small set of
// public, unauthenticated documentation routes (GET /, /robots.txt,
// /sitemap.xml, /llms.txt) so the bare host is useful to people and
// crawlers — see public.go.
//
// Configuration:
//
//	PORT            HTTP listen port (default 8080)
//	ENVIRONMENT     production | development (default development)
//	PLATFORM_API_URL  Default https://platform.buildpulse.io
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/BuildPulseLLC/buildpulse-mcp/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultPort               = "8080"
	streamableHTTP            = "/mcp"
	healthPath                = "/health"
	wellKnownOAuth            = "/.well-known/oauth-authorization-server"
	wellKnownMCP              = "/.well-known/mcp"
	wellKnownProtectedResrc   = "/.well-known/oauth-protected-resource"
	wellKnownProtectedRsrcMCP = "/.well-known/oauth-protected-resource/mcp"

	// wellKnownGlama proves to glama.ai that we control this origin, which
	// is what claims the connector listing at
	// glama.ai/mcp/connectors/io.github.BuildPulseLLC/buildpulse-mcp.
	//
	// This must STAY served. Glama re-checks it periodically and removing it
	// starts a seven-day grace period after which the claim lapses and we
	// lose control of the listing copy. It is not a one-off verification
	// step — do not delete it in a cleanup.
	//
	// The HTTP challenge is used in preference to Glama's GitHub App, which
	// would need standing read access to the BuildPulseLLC org. This grants
	// them nothing beyond proof that we serve this domain.
	wellKnownGlama = "/.well-known/glama.json"

	// wellKnownOpenAIChallenge proves to OpenAI that we control this origin,
	// which is a precondition for submitting the MCP server as a ChatGPT
	// plugin. OpenAI's submission form issues the token; we echo it back
	// here as PLAIN TEXT.
	//
	// Plain text matters: the docs ask for the bare token, not JSON and not
	// a list, so this deliberately does not use writeJSON the way the Glama
	// route next to it does. A JSON-wrapped token fails the check.
	//
	// The token arrives only once submission starts, so the route is wired
	// now and reads OPENAI_APPS_CHALLENGE at startup. Unset, it 404s like
	// any unknown path, which is the correct answer before we have a token
	// and means turning it on is an env var plus a restart, not a deploy of
	// new code on the critical path of a submission.
	wellKnownOpenAIChallenge = "/.well-known/openai-apps-challenge"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}
	env := os.Getenv("ENVIRONMENT")
	if env == "" {
		env = "development"
	}
	platformURL := os.Getenv("PLATFORM_API_URL")
	if platformURL == "" {
		platformURL = mcpserver.DefaultPlatformURL
	}
	if err := mcpserver.ValidateHostedPlatformURL(platformURL); err != nil {
		log.Fatalf("PLATFORM_API_URL: %v", err)
	}

	// Connect to DocumentDB so the OAuth callback can write mcpSession
	// records that platform-api's auth middleware accepts on tool
	// calls. Best-effort: if MONGODB_URI is unset or unreachable the
	// rest of the server keeps working, but OAuth-minted tokens won't
	// authenticate against platform-api. See cmd/mcp-remote/mongo.go.
	initMongo(context.Background())

	// Store: DynamoDB when the three OAUTH_* table names are set,
	// in-memory otherwise. See store.go for the design.
	store := buildOAuthStore(context.Background())
	oauth := newOAuthServer(store, buildCrypter(context.Background()))
	oauth.sandbox = sandboxPolicyFromEnv(os.Getenv)
	log.Printf("sandbox tools: off=%t oauth_general=%t oauth_chatgpt=%t", oauth.sandbox.Off, oauth.sandbox.OAuth, oauth.sandbox.ChatGPT)
	hostname, _ := os.Hostname()

	handler := newHandler(serverDeps{
		platformURL: platformURL,
		hostname:    hostname,
		oauth:       oauth,
		tools:       toolOptionsFromEnv(os.Getenv),
		surfaces:    newSurfaceResolver(store),
	})

	srv := newHTTPServer(":"+port, handler) // timeouts and caps: edge.go

	go func() {
		log.Printf("buildpulse-mcp-remote listening on :%s (env=%s, platform=%s)", port, env, platformURL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// extractToken parses a `Bearer <token>` or legacy `token <token>`
// header into its credential. Returns an error only for missing scheme
// or empty credential — token-shape validation is delegated to
// platform-api, which knows about all supported formats (current
// `bp_<64-hex>`, legacy `<40-hex>`, and OAuth-minted mcpSession
// tokens). Doing format validation here would couple the MCP edge to
// whichever shapes happen to be valid this week.
func extractToken(header string) (string, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", fmt.Errorf("missing Authorization header")
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 {
		return "", fmt.Errorf("malformed Authorization header")
	}
	scheme := strings.ToLower(parts[0])
	if scheme != "bearer" && scheme != "token" {
		// The scheme is not echoed: a credential sent with no scheme and a
		// space in it would otherwise end up in the error, and the log.
		return "", fmt.Errorf("unsupported Authorization scheme (use Bearer or token)")
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", fmt.Errorf("empty Authorization credential")
	}
	return token, nil
}

// requireBearer answers an unauthenticated /mcp request with the OAuth
// challenge the MCP authorization spec requires.
//
// This has to sit in front of the SDK handler rather than inside its
// server factory: the factory can only return nil, which the SDK turns
// into a bare 400. A 400 reads as "bad request" to an MCP client, so it
// never learns that credentials are what's missing — clients reached
// /oauth/register by probing the well-known documents directly, then had
// nowhere to go. RFC 9728 says point at the protected-resource metadata
// from the challenge, which is what makes discovery work end to end.
func requireBearer(next http.Handler) http.Handler {
	challenge := fmt.Sprintf("Bearer resource_metadata=%q",
		strings.TrimSuffix(envOr(envIssuer, defaultIssuer), "/")+wellKnownProtectedResrc)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := extractToken(r.Header.Get("Authorization")); err != nil {
			log.Printf("challenging unauthenticated MCP request: %v (ip=%s)", err, clientIP(r))
			w.Header().Set("WWW-Authenticate", challenge)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			// JSON-RPC-shaped so a client that parses the body rather
			// than the status still sees a structured error.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      nil,
				"error": map[string]any{
					"code":    -32001,
					"message": "authentication required: " + err.Error(),
				},
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withCORS opens CORS for browser-based MCP clients (Claude.ai,
// ChatGPT). Only the headers MCP actually needs are exposed. No
// credentials cookie — we use bearer tokens.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version, Accept")
			// WWW-Authenticate must be readable by browser clients
			// (Claude.ai, ChatGPT), or the 401 challenge below is
			// invisible to them and discovery dead-ends.
			w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, Mcp-Protocol-Version, WWW-Authenticate")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		log.Printf("%s %s -> %d %s",
			r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
	})
}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo a client-supplied X-Request-Id, otherwise mint a tiny one
		// from the start time. CloudWatch-side correlation is plenty.
		id := r.Header.Get("X-Request-Id")
		if id == "" {
			id = fmt.Sprintf("mcp-%d", time.Now().UnixNano())
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// serverDeps is what newHandler needs from the process environment.
// Bundling it means the routing table can be built in a test without
// DocumentDB, DynamoDB or Cognito.
type serverDeps struct {
	// platformURL is the upstream platform-api the MCP tools call.
	platformURL string
	// hostname is the task's own name, captured at startup. It is an
	// internal address (on Fargate, `ip-10-0-x-y` from the task ENI), so it
	// is never sent to a client: /health used to echo it and no longer does.
	hostname string
	// oauth owns the authorization-server endpoints.
	oauth *oauthServer
	// tools are the tool-list switches (toolOptionsFromEnv).
	tools mcpserver.Options
	// surfaces says which sessions are ChatGPT sessions, which are served
	// the pinned ChatGPT surface instead of the switches above (surface.go).
	// Nil: every session is general.
	surfaces *surfaceResolver
}

// sandboxToolOptions turns the hosted server's sandbox switches
// (sandboxPolicyFromEnv, sandbox_grant.go) into the tool-list options.
//
// With MCP_SANDBOX_TOOLS=off nobody is listed the sandbox tools. Otherwise a
// bp_ API token whose organization has sandboxes is, and an OAuth session is
// asked about only when at least one OAuth surface is open: which sessions
// then hold the grant is decided at the consent screen and written on the
// session, and the Platform API answers for each session token.
func sandboxToolOptions(p sandboxPolicy) mcpserver.Options {
	return mcpserver.Options{
		SandboxToolsOff:              p.Off,
		SandboxToolsForOAuthSessions: p.anyOAuth(),
	}
}

// toolOptionsFromEnv reads every tool-list switch of the hosted server: the
// two sandbox switches (sandboxToolOptions) and
//
//	MCP_JOB_EXEC_TOOL=on         offer run_in_job, which runs a command in a
//	                             running CI job as the signed-in person, to
//	                             sessions that are not a bp_ API token.
//	                             Unset: nobody is offered it. The same
//	                             switch makes the OAuth issuer advertise and
//	                             grant the buildpulse.jobs.exec scope
//	                             (oauth_scope.go).
func toolOptionsFromEnv(getenv func(string) string) mcpserver.Options {
	o := sandboxToolOptions(sandboxPolicyFromEnv(getenv))
	o.JobExecTool = jobExecOn(getenv)
	// open_ubuntu_26_fix_pr writes to customer repositories: hosted only
	// when the operator turns it on.
	o.Ubuntu26FixTool = strings.EqualFold(strings.TrimSpace(getenv("MCP_UBUNTU26_FIX_TOOL")), "on")
	return o
}

// newHandler builds the complete routing table plus the middleware chain.
//
// This exists as its own function so tests exercise the same wiring the
// binary serves — in particular that /mcp is behind requireBearer. Asserting
// that on a hand-built handler would prove nothing: the bug worth catching is
// someone registering the raw SDK handler on /mcp again, which is only
// visible in the real table.
func newHandler(d serverDeps) http.Handler {
	mux := http.NewServeMux()

	// Public documentation surfaces: GET / (landing page), /robots.txt,
	// /sitemap.xml, /llms.txt. Exact-match patterns; see public.go.
	registerPublicRoutes(mux)

	// The load balancer's health check, and nothing more: it says the process
	// is serving, not which task or host it is.
	mux.HandleFunc("GET "+healthPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	// Request limits for /mcp and the OAuth endpoints: edge.go.
	limits := newEdgeLimits(os.Getenv)
	// toolOptions are the tool-list switches for one request: the process's
	// own, plus the caller's budget of refused sandbox probes and the
	// organization lookup for the sandbox audit line.
	// A ChatGPT session (surface.go) is served the pinned ChatGPT surface,
	// which ignores every switch.
	toolOptions := func(r *http.Request, token string) mcpserver.Options {
		o := d.tools
		o.SandboxProbeGate = limits.probeGate(r)
		o.AuditOrganization = true
		o.ChatGPTSurface = d.surfaces.surfaceFor(r.Context(), token) == surfaceChatGPT
		return o
	}
	// mayUseSandboxes is the same cached answer the tool list is built from.
	mayUseSandboxes := func(r *http.Request, token string) bool {
		o := toolOptions(r, token)
		if o.ChatGPTSurface {
			return false
		}
		return mcpserver.NewClient(d.platformURL, token).SandboxesVisible(r.Context(), o)
	}

	// The Streamable HTTP MCP transport. The Go SDK's
	// NewStreamableHTTPHandler asks us for a *Server per inbound
	// request — we use that hook to bind the request's Authorization
	// token to the server's outbound calls.
	//
	// Stateless: true skips Mcp-Session-Id validation and treats every
	// POST as a fresh, self-contained request. This is the right mode
	// for BuildPulse because:
	//   1. Every tool is read-only against platform-api; we never need
	//      server->client requests (the only thing Stateless mode
	//      rejects — see the StreamableHTTPOptions godoc).
	//   2. Without per-session in-process state, the ALB can freely
	//      round-robin requests across ECS tasks. This is what lets
	//      mcp-remote run min/max_capacity=2 (or more) safely; cookie
	//      stickiness still works for browser clients but is no longer
	//      load-bearing for SDK clients that don't keep a cookie jar.
	// OAuth-flow state (clients, codes, pending) is separately persisted
	// to DynamoDB via store_dynamo.go, so the OAuth surface area is also
	// task-independent.
	streamable := mcp.NewStreamableHTTPHandler(
		func(r *http.Request) *mcp.Server {
			token, err := extractToken(r.Header.Get("Authorization"))
			if err != nil {
				// Unreachable in practice: requireBearer rejects these
				// before the SDK is handed the request, because the SDK
				// answers a nil server with 400 and an MCP client needs
				// a 401 challenge to know it should authenticate. Kept
				// as defence in depth if the wrapper is ever dropped.
				log.Printf("rejecting MCP session (unchallenged path): %v (remote=%s)", err, r.RemoteAddr)
				return nil
			}
			client := mcpserver.NewClient(d.platformURL, token)
			return mcpserver.NewWithOptions(client, toolOptions(r, token))
		},
		&mcp.StreamableHTTPOptions{Stateless: true},
	)
	guarded := limits.guardMCP(requireBearer(streamable), mayUseSandboxes)
	mux.Handle("/mcp", guarded)
	mux.Handle("/mcp/", guarded)

	// MCP discovery — clients (Claude.ai's Connector picker, etc.)
	// fetch /.well-known/mcp to learn what the server offers.
	mux.HandleFunc("GET "+wellKnownMCP, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"server": map[string]any{
				"name":    mcpserver.ServerImplementation.Name,
				"title":   mcpserver.ServerImplementation.Title,
				"version": mcpserver.ServerImplementation.Version,
			},
			"endpoints": map[string]string{
				"streamable_http": "/mcp",
			},
			"authentication": map[string]any{
				"types": []string{"bearer"},
				"bearer": map[string]any{
					"header":      "Authorization",
					"scheme":      "Bearer",
					"description": "BuildPulse API token (created at https://buildpulse.io). Accepted shapes: `bp_<64-hex>` (current) or `<40-hex>` (legacy).",
				},
			},
			"documentation": "https://platform.buildpulse.io/docs/mcp",
		})
	})

	// OAuth 2.1 authorization server. See oauth.go for the full
	// design. The flow is:
	//   /.well-known/oauth-authorization-server  → RFC 8414 metadata
	//   POST /oauth/register                     → RFC 7591 dynamic registration
	//   GET  /oauth/authorize                    → redirects to Cognito Hosted UI
	//   GET  /oauth/callback                     → Cognito redirects back here
	//   POST /oauth/token                        → code exchange (PKCE)
	//   POST /oauth/revoke                       → RFC 7009 token revocation
	//
	// When COGNITO_DOMAIN / COGNITO_CLIENT_ID are unset, /authorize
	// returns 501 with a clear message and the metadata document
	// surfaces `x-buildpulse-oauth-status=unconfigured`. Bearer-token
	// auth on the MCP endpoint continues to work either way.
	//
	// Store: DynamoDB when the three OAUTH_* table names are set,
	// in-memory otherwise. See store.go for the design.
	mux.HandleFunc("GET "+wellKnownOAuth, d.oauth.metadata)
	mux.HandleFunc("POST /oauth/register", d.oauth.register)
	// Registration keeps its own, slower limiter (register_guard.go); the
	// rest are rated per client address and their bodies capped (edge.go).
	mux.Handle("GET /oauth/authorize", limits.guardOAuth(limits.oauthAuthorize, "oauth authorize", d.oauth.authorize))
	mux.Handle("POST /oauth/authorize", limits.guardOAuth(limits.oauthAuthorize, "oauth authorize", d.oauth.authorize))
	mux.Handle("GET /oauth/callback", limits.guardOAuth(limits.oauthOther, "oauth callback", d.oauth.callback))
	mux.Handle("POST /oauth/consent", limits.guardOAuth(limits.oauthOther, "oauth consent", d.oauth.consent))
	mux.Handle("POST /oauth/token", limits.guardOAuth(limits.oauthToken, "oauth token", d.oauth.token))
	mux.Handle("POST /oauth/revoke", limits.guardOAuth(limits.oauthOther, "oauth revoke", d.oauth.revoke))

	// RFC 9728 OAuth 2.0 Protected Resource Metadata. Newer MCP
	// clients (Claude Code, Cursor) probe this endpoint to learn
	// which authorization server protects the `/mcp` resource.
	// We point them at our own RFC 8414 metadata document.
	// Built from the issuer, not hardcoded: on dev these must describe
	// dev, or a client that follows the challenge is handed production's
	// authorization server and the discovery chain dead-ends.
	issuer := strings.TrimSuffix(d.oauth.issuer, "/")
	protectedResource := func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"resource":                 issuer + "/mcp",
			"authorization_servers":    []string{issuer},
			"bearer_methods_supported": []string{"header"},
			"resource_documentation":   "https://platform.buildpulse.io/docs/mcp",
		}
		// Scopes are listed here only while run_in_job is on. A client picks
		// the scopes it asks for from this list, so this is what puts
		// buildpulse.jobs.exec in front of the person on the consent screen.
		// With the switch off the document is what it always was.
		if d.oauth.jobExec {
			doc["scopes_supported"] = d.oauth.scopes()
		}
		writeJSON(w, doc)
	}
	mux.HandleFunc("GET "+wellKnownProtectedResrc, protectedResource)
	mux.HandleFunc("GET "+wellKnownProtectedRsrcMCP, protectedResource)

	// Glama connector ownership proof. See wellKnownGlama.
	mux.HandleFunc("GET "+wellKnownGlama, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"$schema": "https://glama.ai/mcp/schemas/connector.json",
			"claim":   "glama_claim_TLPrMCHWZpd0JXo1e4XzroB_vTjdJjJ8",
		})
	})

	// OpenAI plugin ownership proof. See wellKnownOpenAIChallenge.
	// Read once here rather than per request: the value cannot change
	// without a restart anyway, and this keeps the unset case to a single
	// branch at startup.
	if challenge := strings.TrimSpace(os.Getenv("OPENAI_APPS_CHALLENGE")); challenge != "" {
		mux.HandleFunc("GET "+wellKnownOpenAIChallenge, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(challenge))
		})
	}

	return withReadDeadlineControl(withRequestID(withLogging(withHSTS(withCORS(mux)))))
}
