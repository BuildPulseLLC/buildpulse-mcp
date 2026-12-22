package main

// OAuth 2.1 + PKCE + Dynamic Client Registration scaffolding for the
// hosted BuildPulse MCP. This is the path required by the Anthropic
// Connectors program and ChatGPT's connector partner program — both
// expect the MCP server to be a proper OAuth 2.1 authorization server
// at the same origin as the MCP endpoint.
//
// Design:
//
//   - The MCP server is the OAuth authorization server (issuer =
//     https://mcp.buildpulse.io). It owns /authorize, /token, /revoke,
//     and /register endpoints, plus the discovery document at
//     /.well-known/oauth-authorization-server.
//
//   - Actual user authentication is delegated to Cognito Hosted UI
//     (already in production for the BuildPulse web app). After the
//     user authorizes there, Cognito redirects back to our /oauth/callback,
//     we exchange the Cognito code for an ID token, map the user to
//     their BuildPulse organization, and mint our own short-lived
//     access token that the MCP server accepts as a Bearer.
//
//   - Bearer tokens issued here are 40-char hex strings, persisted to
//     DocumentDB's `mcpSessions` collection. platform-api's auth
//     middleware looks them up there on every tool call. (This is a
//     separate credential type from user-supplied BuildPulse API
//     tokens, which can be either `bp_<64-hex>` or legacy `<40-hex>`
//     and live in the `apiTokens` collection.) See `Production TODOs`
//     below for how to persist these.
//
// Production TODOs (intentionally not blocking the scaffold):
//
//   1. **Persistence** — clients, codes, and tokens currently live in
//      in-memory sync.Maps. For multi-task ECS deploys (and for any
//      session that has to survive task restarts) these need to move
//      to DynamoDB. Each store has its own table; the access patterns
//      are simple key/value with TTL.
//
//   2. **Platform-api integration** — currently the issued access
//      tokens are never validated against any real org. Wire one of:
//        (a) Have platform-api accept "mcp:<random>" tokens by
//            consulting a new collection `mcpSessionTokens` keyed
//            by hashedToken (matches the existing apiTokens pattern).
//        (b) When the MCP receives a Bearer token, look it up in
//            DynamoDB and forward the underlying BuildPulse API
//            token to platform-api. (Current code path; just needs
//            the storage swap from in-memory to DynamoDB.)
//
//   3. **Cognito wiring** — the constants below assume Cognito Hosted
//      UI at oauth.buildpulse.io. Plumb the actual client ID +
//      secret via environment / Secrets Manager. The current code
//      reads env vars but tolerates missing values (returns 501 with a
//      clear message).
//
//   4. **Scopes**: `buildpulse.read`, which every authorization carries,
//      and `buildpulse.jobs.exec` for the run_in_job tool, which exists only
//      while the operator has that tool turned on. See oauth_scope.go.
//
//   5. **Token revocation** — RFC 7009 POST /oauth/revoke. Access tokens
//      are deleted from mcpSessions; refresh tokens are popped from the
//      OAuth store. Public clients (token_endpoint_auth_method=none).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// Access tokens expire in one hour. Short enough that compromised
	// tokens are time-limited; long enough that we don't churn through
	// refresh-token flows. This is also the window within which an
	// offboarded user's access ends: once their Cognito account is
	// disabled the next refresh (see tokenRefresh) fails, and the last
	// access token they hold stops working when it expires.
	accessTokenTTL = 1 * time.Hour

	// Authorization codes are single-use and expire in 60 seconds —
	// just long enough for the client to make the /token request.
	authCodeTTL = 60 * time.Second

	// Refresh tokens live up to 30 days — the same ceiling as the
	// Cognito app client's refresh_token_validity (environment/cognito.tf
	// aws_cognito_user_pool_client.mcp_client). We intentionally do NOT
	// extend this on rotation: our refresh token must die when the
	// upstream Cognito refresh token does, so the whole session is capped
	// at ~30 days from the original interactive login — mirroring how the
	// web app (Amplify) behaves.
	refreshTokenTTL = 30 * 24 * time.Hour

	// The scope every authorization carries. Read-only. The one other scope
	// is jobExecScope (oauth_scope.go).
	defaultScope = "buildpulse.read"

	// Cognito Hosted UI domain. Resolved at request time so deploys can
	// override via env var without rebuilding.
	envCognitoDomain    = "COGNITO_DOMAIN"
	envCognitoClientID  = "COGNITO_CLIENT_ID"
	envCognitoSecret    = "COGNITO_CLIENT_SECRET"
	envIssuer           = "MCP_ISSUER"
	defaultIssuer       = "https://mcp.buildpulse.io"
	defaultRedirectPath = "/oauth/callback"
)

// oauthServer holds the in-memory authorization-server state. All
// stores are concurrent-safe.
type oauthServer struct {
	issuer string

	// Cognito upstream — when these are empty, /authorize returns 501
	// with a clear message instead of half-implementing the flow.
	cognitoDomain   string
	cognitoClientID string
	cognitoSecret   string

	// cognitoSSOClientID is the public (web) Cognito app client used for the
	// SSO leg of the login (sso_login.go). Empty switches the email step off.
	cognitoSSOClientID string
	ssoLookup          ssoLookupFunc
	ssoLimiter         *rateLimiter
	ssoMinLatency      time.Duration

	// State persistence — abstracted behind the Store interface so the
	// same OAuth code path runs whether we're backed by sync.Maps
	// (local dev / desired_count=1) or DynamoDB (production HA). See
	// store.go for the design context.
	store Store

	// crypter reversibly protects the upstream Cognito refresh token
	// before it is written to the refresh-token store. Unlike the MCP
	// tokens we only ever store hashed, the Cognito refresh token must be
	// recoverable to drive Cognito's refresh grant, so it is encrypted at
	// the application layer (KMS in prod, passthrough in local dev). See
	// crypto.go.
	crypter crypter

	// Internal HTTP client for Cognito calls. Carved out so tests can
	// inject a fake.
	http *http.Client

	// registerLimiter bounds unauthenticated writes to the (durable,
	// un-TTL'd) clients table. See register_guard.go.
	registerLimiter *rateLimiter

	// jobExec is the operator's switch for run_in_job (MCP_JOB_EXEC_TOOL=on).
	// Only with it on is the buildpulse.jobs.exec scope advertised, shown on
	// the consent screen and granted. See oauth_scope.go.
	jobExec bool

	// sandbox is the operator's switches for the sandbox grant
	// (sandbox_grant.go). The zero value offers it to nobody.
	sandbox sandboxPolicy

	// The DocumentDB reads and the session write, as fields so tests can
	// drive the flow without a database. Defaults are the functions in
	// mongo.go.
	userOrgs       func(ctx context.Context, sub, email string) ([]string, error)
	sandboxOrgsFor func(ctx context.Context, sub, email string) ([]sandboxOrg, error)
	persistSession func(ctx context.Context, token string, sess mcpSession, ttl time.Duration) error
}

func newOAuthServer(store Store, cr crypter) *oauthServer {
	if store == nil {
		store = newMemoryStore()
	}
	if cr == nil {
		cr = plaintextCrypter{}
	}
	return &oauthServer{
		issuer:          envOr(envIssuer, defaultIssuer),
		cognitoDomain:   envOr(envCognitoDomain, ""),
		cognitoClientID: envOr(envCognitoClientID, ""),
		cognitoSecret:   envOr(envCognitoSecret, ""),

		cognitoSSOClientID: envOr(envCognitoSSOClientID, ""),
		ssoLookup:          lookupSSORoute,
		ssoLimiter:         newRateLimiter(ssoLookupPerIP, ssoLookupWindow),
		ssoMinLatency:      ssoLookupMinLatency,

		store:           store,
		crypter:         cr,
		http:            &http.Client{Timeout: 10 * time.Second},
		registerLimiter: newRateLimiter(registerRateLimit, registerRateWindow),
		jobExec:         jobExecOn(getenv),
		userOrgs:        resolveUserOrgs,
		sandboxOrgsFor:  resolveSandboxOrgs,
		persistSession:  persistMCPSession,
	}
}

// registeredClient is the in-memory representation of a dynamically
// registered OAuth client (RFC 7591). Today we don't authenticate
// clients on /token at all because PKCE handles the cross-app
// integrity guarantee — clients are public per the spec when they
// can't keep secrets (any local stdio/desktop MCP client).
type registeredClient struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name,omitempty"`
	RedirectURIs []string `json:"redirect_uris"`
	GrantTypes   []string `json:"grant_types"`
	// CreatedAt is serialized as Unix epoch seconds (an integer) per
	// RFC 7591 §3.2.1 — NOT as Go's default RFC 3339 string. The
	// MCP SDK / Claude Code's OAuth client validates this field
	// against a number-schema and rejects the registration response
	// when it's a string. See MarshalJSON below.
	CreatedAt time.Time `json:"-"`
}

// MarshalJSON renders registeredClient with `client_id_issued_at`
// as the RFC 7591-compliant Unix-seconds integer. Otherwise we'd
// inherit Go's time.Time → RFC 3339 string default and break OAuth
// clients that validate against the spec.
func (c *registeredClient) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ClientID          string   `json:"client_id"`
		ClientName        string   `json:"client_name,omitempty"`
		RedirectURIs      []string `json:"redirect_uris"`
		GrantTypes        []string `json:"grant_types"`
		ClientIDIssuedAt  int64    `json:"client_id_issued_at"`
		TokenEndpointAuth string   `json:"token_endpoint_auth_method"`
	}{
		ClientID:          c.ClientID,
		ClientName:        c.ClientName,
		RedirectURIs:      c.RedirectURIs,
		GrantTypes:        c.GrantTypes,
		ClientIDIssuedAt:  c.CreatedAt.Unix(),
		TokenEndpointAuth: "none", // PKCE-only, public clients
	})
}

type authorizationCode struct {
	Code            string
	ClientID        string
	RedirectURI     string
	CodeChallenge   string
	Scope           string
	UserSubject     string // Cognito user sub
	UserEmail       string
	OrganizationIDs []string // org UUIDs resolved at callback time
	// CognitoRefreshEnc is the upstream Cognito refresh token, already
	// encrypted by s.crypter at callback time. It rides along in the
	// short-lived (60s) auth code so /token can persist it into the
	// refresh-token store. Plaintext never lands in any store.
	CognitoRefreshEnc string
	Expires           time.Time
	// Surface is the client family (sandbox_grant.go clientSurface).
	// SandboxOrgID is the organization the user chose to charge sandboxes
	// to on the consent screen; empty means read access only.
	Surface      string
	SandboxOrgID string
	// CognitoApp tags which Cognito app client signed the user in
	// (cognitoAppSSO or "" for the MCP client), so a refresh uses the same one.
	CognitoApp string
}

// refreshToken is a persisted OAuth refresh token. It is OAuth-internal
// state (never read by platform-api — only mcpSessions are), so it lives
// in the same Store as clients/codes/pending rather than in DocumentDB.
//
// Each refresh carries the encrypted upstream Cognito refresh token so
// tokenRefresh can call Cognito's refresh grant: that call is the
// revocation gate. Rotation is single-use — PopRefresh consumes the
// presented token and a fresh one is issued (OAuth 2.1 §4.14 for public
// clients). Expires is an absolute deadline that is carried forward
// unchanged across rotations (see refreshTokenTTL).
type refreshToken struct {
	HashedToken       string // base64(sha256(refresh token)) — the store key
	ClientID          string
	Scope             string
	UserSubject       string
	UserEmail         string
	OrganizationIDs   []string
	CognitoRefreshEnc string // s.crypter-encrypted upstream Cognito refresh token
	Expires           time.Time
	// Surface and SandboxOrgID carry the user's consent-screen choice across
	// rotations. Scope stays the scope without sandbox:write: whether the
	// grant is in effect is decided again at every refresh (sandboxGrantFor).
	Surface      string
	SandboxOrgID string
	// CognitoApp: see authorizationCode.CognitoApp.
	CognitoApp string
}

// pendingAuth bridges the original /authorize request to the Cognito
// callback. We use our own state value to find it; the original
// client state is preserved so we can echo it back unchanged.
type pendingAuth struct {
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	OriginalState string
	Scope         string
	Expires       time.Time

	// The fields below are empty during the Cognito hop and populated
	// once the user comes back authenticated, when the same record is
	// re-stashed under a consentPrefix key to back the consent screen.
	// Keeping one struct for both stages avoids a fourth table; see
	// consent.go.
	ClientName        string
	UserSubject       string
	UserEmail         string
	OrganizationIDs   []string
	CognitoRefreshEnc string
	// Surface is the client family; SandboxOrgs the organizations the user
	// may charge sandboxes to (owner or admin), set only when the surface is
	// offered the sandbox grant. Empty: the consent screen shows no sandbox
	// choice at all.
	Surface     string
	SandboxOrgs []sandboxOrg

	// CognitoApp and CognitoVerifier are set on the SSO leg (sso_login.go):
	// the public app client signed the user in with PKCE, and the verifier is
	// needed to redeem the code at the callback. They live only for the
	// 15 minutes of the pending record.
	CognitoApp      string
	CognitoVerifier string
}

// register handles RFC 7591 dynamic client registration. We accept
// any reasonable input; the only real constraint is that
// `redirect_uris` is non-empty.
func (s *oauthServer) register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		GrantTypes              []string `json:"grant_types"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if s.registerLimiter != nil && !s.registerLimiter.allow(clientIP(r)) {
		log.Printf("register: rate limited ip=%s", clientIP(r))
		w.Header().Set("Retry-After", "600")
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many client registrations from this address; try again later")
		return
	}
	// Cap the body: this endpoint is unauthenticated, so an unbounded
	// read is an easy way to burn memory on every ECS task at once.
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "could not decode JSON body")
		return
	}
	if err := validateRegistration(req.ClientName, req.RedirectURIs); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
		return
	}

	clientID := "mcp_" + randomHex(16)
	c := &registeredClient{
		ClientID:     clientID,
		ClientName:   req.ClientName,
		RedirectURIs: req.RedirectURIs,
		GrantTypes:   defaultIfEmpty(req.GrantTypes, []string{"authorization_code", "refresh_token"}),
		CreatedAt:    time.Now(),
	}
	if err := s.store.PutClient(r.Context(), c); err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to persist client registration")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(c)
}

// authorize is the first leg of the OAuth dance. Validates the
// client + PKCE challenge, stashes the request in `pending`, and
// redirects the browser to Cognito Hosted UI.
func (s *oauthServer) authorize(w http.ResponseWriter, r *http.Request) {
	if s.cognitoDomain == "" || s.cognitoClientID == "" {
		oauthError(w, http.StatusNotImplemented, "server_misconfigured",
			"OAuth is not configured (COGNITO_DOMAIN / COGNITO_CLIENT_ID env vars). Use Bearer-token auth instead — see https://platform.buildpulse.io/docs/mcp")
		return
	}

	// Query for GET; the email step posts the same parameters as a form.
	_ = r.ParseForm()
	q := r.Form
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	scope := q.Get("scope")
	state := q.Get("state")

	if responseType != "code" {
		oauthError(w, http.StatusBadRequest, "unsupported_response_type", "only 'code' is supported")
		return
	}
	client, err := s.store.GetClient(r.Context(), clientID)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client", "unknown client_id; register via /oauth/register first")
		return
	}
	if !contains(client.RedirectURIs, redirectURI) {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri was not registered")
		return
	}
	if codeChallenge == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "code_challenge is required (PKCE)")
		return
	}
	if codeChallengeMethod != "S256" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "code_challenge_method must be 'S256'")
		return
	}
	// Record the scopes this server has, not whatever was sent (oauth_scope.go).
	scope, droppedScopes, err := normalizeScopeFor(scope, s.scopes())
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}
	if len(droppedScopes) > 0 {
		log.Printf("authorize: client=%s asked for %d unsupported scope(s) %q; granting %q", clientID, len(droppedScopes), droppedScopes, scope)
	}

	step, ssoProvider, notice := s.decideLogin(r, q)
	if step == stepAsk {
		renderLoginPage(w, q, notice)
		return
	}

	pending := &pendingAuth{
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		OriginalState: state,
		Scope:         scope,
		Expires:       time.Now().Add(15 * time.Minute),
	}
	cognitoURL := ""
	internalState := randomHex(16)
	if step == stepSSO {
		verifier, challenge := pkcePair()
		pending.CognitoApp = cognitoAppSSO
		pending.CognitoVerifier = verifier
		cognitoURL = s.ssoAuthorizeURL(internalState, ssoProvider, challenge)
	} else {
		cognitoURL = s.cognitoDomain + "/oauth2/authorize?" + url.Values{
			"response_type": {"code"},
			"client_id":     {s.cognitoClientID},
			"redirect_uri":  {s.issuer + defaultRedirectPath},
			"scope":         {"openid email profile"},
			"state":         {internalState},
		}.Encode()
	}
	if err := s.store.PutPending(r.Context(), internalState, pending); err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to persist authorization state")
		return
	}
	http.Redirect(w, r, cognitoURL, http.StatusFound)
}

// callbackError handles Cognito sending the browser back with an error instead
// of a code, which is how a trigger refusal (SSO_REQUIRED, ...) arrives. The
// pending record names the client's own registered redirect URI, so the error
// goes back to the client the way RFC 6749 section 4.1.2.1 wants, with a fixed
// message instead of Cognito's text.
func (s *oauthServer) callbackError(w http.ResponseWriter, r *http.Request, internalState string) {
	pending, err := s.store.PopPending(r.Context(), internalState)
	if err != nil || time.Now().After(pending.Expires) {
		renderConsentError(w, "Sign-in did not complete",
			"This sign-in request is no longer valid. Start the connection again from the application.")
		return
	}
	desc := describeCognitoError(r.URL.Query().Get("error_description"))
	log.Printf("callback: cognito refused the sign-in client=%s: %s", pending.ClientID, desc)
	handOffToClient(w, r, appendQuery(pending.RedirectURI, url.Values{
		"error":             {"access_denied"},
		"error_description": {desc},
		"state":             {pending.OriginalState},
	}))
}

// callback finishes the dance: Cognito redirects here with a code, we
// exchange it for an ID token, mint our own short-lived authorization
// code, and redirect back to the original client.
func (s *oauthServer) callback(w http.ResponseWriter, r *http.Request) {
	cognitoCode := r.URL.Query().Get("code")
	internalState := r.URL.Query().Get("state")
	if cognitoCode == "" && internalState != "" && r.URL.Query().Get("error") != "" {
		s.callbackError(w, r, internalState)
		return
	}
	if cognitoCode == "" || internalState == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "missing code or state")
		return
	}

	pending, err := s.store.PopPending(r.Context(), internalState)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "no pending authorization for this state")
		return
	}
	if time.Now().After(pending.Expires) {
		oauthError(w, http.StatusBadRequest, "invalid_request", "authorization request has expired; restart from /authorize")
		return
	}

	// Exchange the Cognito code for an ID token + refresh token. We don't
	// validate the ID token signature here — Cognito is trusted as the
	// upstream IdP, and we're going through TLS to its token endpoint.
	// The refresh token lets us later re-mint access tokens (and re-check
	// that the user is still valid) without another interactive login.
	idClaims, cognitoRefresh, err := s.exchangeCognitoCode(r.Context(), pending.CognitoApp, cognitoCode, pending.CognitoVerifier)
	if err != nil {
		oauthError(w, http.StatusBadGateway, "upstream_error", "failed to exchange Cognito code: "+err.Error())
		return
	}

	// Encrypt the upstream Cognito refresh token before it touches any
	// store. Best-effort: if Cognito returned none (unexpected) or
	// encryption fails, we simply won't issue a refresh token — the user
	// still gets a working 1h access token, exactly as before this
	// feature existed. No regression, just no silent refresh.
	var cognitoRefreshEnc string
	if cognitoRefresh != "" {
		if enc, eerr := s.crypter.Encrypt(r.Context(), cognitoRefresh); eerr != nil {
			log.Printf("callback: encrypt cognito refresh token failed for sub=%s: %v (refresh disabled for this session)", idClaims.Sub, eerr)
		} else {
			cognitoRefreshEnc = enc
		}
	} else {
		log.Printf("callback: cognito returned no refresh_token for sub=%s (refresh disabled for this session)", idClaims.Sub)
	}

	// Resolve the Cognito user's BuildPulse org memberships so the
	// mcpSession persisted at /token can scope subsequent tool calls.
	// Logged either way so the downstream-tool-call 401 has a
	// breadcrumb.
	orgIDs, oerr := s.userOrgs(r.Context(), idClaims.Sub, idClaims.Email)
	if oerr != nil {
		log.Printf("resolveUserOrgs failed for sub=%s email=%s: %v", idClaims.Sub, idClaims.Email, oerr)
		orgIDs = nil
	} else {
		log.Printf("resolveUserOrgs ok for sub=%s email=%s: %d orgs", idClaims.Sub, idClaims.Email, len(orgIDs))
	}

	// The sandbox grant is offered only on a surface the operator opened,
	// and only for organizations this user may spend for (sandbox_grant.go).
	// Any failure here leaves the consent screen exactly as it was: read
	// access only.
	pending.Surface = clientSurface(pending.RedirectURI)
	pending.SandboxOrgs = nil
	if s.sandbox.offered(pending.Surface) {
		pending.SandboxOrgs = s.chargeableOrgs(r.Context(), idClaims.Sub, idClaims.Email, orgIDs)
	}

	// The user is authenticated, but nothing is authorized yet. Because
	// any unauthenticated party can register a client pointing at a
	// redirect URI they control, minting the code here would let a
	// crafted /authorize link turn a live Cognito session into a code
	// delivered to the attacker without the user ever seeing a
	// BuildPulse screen. Stash the authenticated state and ask.
	clientName := pending.ClientID
	if c, cerr := s.store.GetClient(r.Context(), pending.ClientID); cerr == nil && c.ClientName != "" {
		clientName = c.ClientName
	}
	pending.ClientName = clientName
	pending.UserSubject = idClaims.Sub
	pending.UserEmail = idClaims.Email
	pending.OrganizationIDs = orgIDs
	pending.CognitoRefreshEnc = cognitoRefreshEnc
	pending.CognitoVerifier = "" // spent; never carried into the consent record

	consentKey, err := s.stashConsent(r.Context(), pending)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to persist authorization state")
		return
	}

	destLabel, recognised := classifyDestination(pending.RedirectURI)
	log.Printf("callback: awaiting consent sub=%s client=%s (%s) recognised=%t surface=%s sandbox_orgs=%d",
		idClaims.Sub, pending.ClientID, clientName, recognised, pending.Surface, len(pending.SandboxOrgs))
	renderConsent(w, consentView{
		ClientName:  clientName,
		RedirectURI: pending.RedirectURI,
		UserEmail:   idClaims.Email,
		ConsentKey:  consentKey,
		Recognised:  recognised,
		DestLabel:   destLabel,
		JobExec:     hasScope(pending.Scope, jobExecScope),
		SandboxOrgs: pending.SandboxOrgs,
	})
}

// chargeableOrgs is the organizations the user may charge sandboxes to:
// owner or admin there, and one of the memberships the session will carry.
// An error reads as none.
func (s *oauthServer) chargeableOrgs(ctx context.Context, sub, email string, memberOf []string) []sandboxOrg {
	orgs, err := s.sandboxOrgsFor(ctx, sub, email)
	if err != nil {
		log.Printf("resolveSandboxOrgs failed for sub=%s: %v (no sandbox choice offered)", sub, err)
		return nil
	}
	out := make([]sandboxOrg, 0, len(orgs))
	for _, o := range orgs {
		if o.ID != "" && contains(memberOf, o.ID) {
			out = append(out, o)
		}
	}
	return out
}

// sandboxGrantFor decides whether a session minted now holds the sandbox
// grant for orgID: the user chose that organization on the consent screen
// (orgID is non-empty), the operator's switch for the client's surface is
// still on, and the user is still an owner or admin there. Checked at the
// code exchange and again at every refresh, so a switch turned off or a role
// taken away ends the grant within one access-token lifetime. It fails
// closed: a lookup error mints a read-only session.
func (s *oauthServer) sandboxGrantFor(ctx context.Context, surface, orgID, sub, email string, memberOf []string) string {
	if orgID == "" || !s.sandbox.offered(surface) {
		return ""
	}
	if _, ok := sandboxOrgByID(s.chargeableOrgs(ctx, sub, email, memberOf), orgID); !ok {
		return ""
	}
	return orgID
}

// token is the /oauth/token endpoint. It dispatches on grant_type:
// authorization_code (initial PKCE exchange) and refresh_token (silent
// re-mint, Cognito-validated).
func (s *oauthServer) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "could not parse form body")
		return
	}
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		s.tokenAuthorizationCode(w, r)
	case "refresh_token":
		s.tokenRefresh(w, r)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type",
			"only 'authorization_code' and 'refresh_token' are supported")
	}
}

// revoke implements RFC 7009 Token Revocation. Public clients (PKCE)
// post token + optional token_type_hint. Unknown tokens still 200 so
// clients cannot probe the store. We try both stores: mcpSessions for
// access tokens, the OAuth refresh store for refresh tokens.
func (s *oauthServer) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "could not parse form body")
		return
	}
	token := r.PostFormValue("token")
	if token == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	hint := r.PostFormValue("token_type_hint")
	hashed := hashTokenB64(token)

	revokeAccess := hint == "" || hint == "access_token"
	revokeRefresh := hint == "" || hint == "refresh_token"
	if hint != "" && hint != "access_token" && hint != "refresh_token" {
		revokeAccess = true
		revokeRefresh = true
	}

	if revokeAccess {
		deleteMCPSession(r.Context(), token)
	}
	if revokeRefresh {
		if _, err := s.store.PopRefresh(r.Context(), hashed); err != nil && !errors.Is(err, ErrNotFound) {
			log.Printf("oauth/revoke: PopRefresh: %v", err)
		}
	}
	// Hint can be wrong (client thought it was a refresh token). Try the
	// other store so a confused client still lands a revocation.
	if hint == "refresh_token" {
		deleteMCPSession(r.Context(), token)
	}
	if hint == "access_token" {
		if _, err := s.store.PopRefresh(r.Context(), hashed); err != nil && !errors.Is(err, ErrNotFound) {
			log.Printf("oauth/revoke: PopRefresh: %v", err)
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// tokenAuthorizationCode handles the initial PKCE code exchange. On
// success it persists an mcpSession (so platform-api accepts the access
// token) and, when the session carries an upstream Cognito refresh
// token, issues a rotating refresh token so the client can stay signed
// in for up to refreshTokenTTL without another interactive login.
func (s *oauthServer) tokenAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	code := r.PostFormValue("code")
	codeVerifier := r.PostFormValue("code_verifier")
	clientID := r.PostFormValue("client_id")
	redirectURI := r.PostFormValue("redirect_uri")

	auth, err := s.store.PopCode(r.Context(), code)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "code is unknown or has already been used")
		return
	}
	if time.Now().After(auth.Expires) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "code has expired (60s TTL)")
		return
	}
	if auth.ClientID != clientID {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "code was issued to a different client")
		return
	}
	if redirectURI != "" && redirectURI != auth.RedirectURI {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri must match the one used in /authorize")
		return
	}

	// Verify PKCE: SHA256(code_verifier) base64url-encoded (no padding)
	// must equal the stored code_challenge.
	if codeVerifier == "" {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "code_verifier is required (PKCE)")
		return
	}
	if !verifyPKCE(codeVerifier, auth.CodeChallenge) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}

	accessToken := randomHex(20) // 40-hex chars; persisted to mcpSessions (separate from apiTokens)

	// What the person approved, less anything this server no longer grants.
	// It is what the session records, what the token response reports and
	// what every refresh of this session starts from.
	scope := s.stillGranted(auth.Scope)

	// Persist the session in DocumentDB so platform-api's auth
	// middleware accepts the token on tool calls. Errors are logged
	// but don't fail the OAuth flow — the downstream 401 (if any) is
	// the actionable surface; the OAuth client did nothing wrong.
	sandboxOrgID := s.sandboxGrantFor(r.Context(), auth.Surface, auth.SandboxOrgID, auth.UserSubject, auth.UserEmail, auth.OrganizationIDs)
	if perr := s.persistSession(r.Context(), accessToken, mcpSession{
		UserSubject: auth.UserSubject, UserEmail: auth.UserEmail, OrganizationIDs: auth.OrganizationIDs,
		Scopes:   scopeList(scope),
		ClientID: auth.ClientID, Surface: auth.Surface, SandboxOrgID: sandboxOrgID,
	}, accessTokenTTL); perr != nil {
		log.Printf("persistMCPSession failed for %s (%d orgs): %v", auth.UserEmail, len(auth.OrganizationIDs), perr)
	} else {
		log.Printf("persistMCPSession ok for %s (%d orgs) surface=%s sandbox=%t", auth.UserEmail, len(auth.OrganizationIDs), auth.Surface, sandboxOrgID != "")
	}

	resp := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(accessTokenTTL.Seconds()),
		"scope":        grantedScope(scope, sandboxOrgID != ""),
	}

	// Issue a refresh token only if we captured an (encrypted) upstream
	// Cognito refresh token at callback time. Best-effort: a store
	// failure just omits refresh_token — the client keeps a working 1h
	// access token, same as before this feature.
	if auth.CognitoRefreshEnc != "" {
		refreshTokenStr := randomHex(32)
		rt := &refreshToken{
			HashedToken:       hashTokenB64(refreshTokenStr),
			ClientID:          auth.ClientID,
			Scope:             scope,
			UserSubject:       auth.UserSubject,
			UserEmail:         auth.UserEmail,
			OrganizationIDs:   auth.OrganizationIDs,
			CognitoRefreshEnc: auth.CognitoRefreshEnc,
			Expires:           time.Now().Add(refreshTokenTTL),
			Surface:           auth.Surface,
			SandboxOrgID:      auth.SandboxOrgID,
			CognitoApp:        auth.CognitoApp,
		}
		if perr := s.store.PutRefresh(r.Context(), rt); perr != nil {
			log.Printf("PutRefresh failed for %s: %v (no refresh_token issued)", auth.UserEmail, perr)
		} else {
			resp["refresh_token"] = refreshTokenStr
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// tokenRefresh handles the refresh_token grant. It consumes the
// presented refresh token (single-use rotation), then uses the stored
// upstream Cognito refresh token to re-authenticate against Cognito.
// That Cognito call is the revocation gate: for a disabled/offboarded
// user Cognito rejects the refresh, we return invalid_grant, and the
// MCP client is forced back through interactive login (which also fails
// for a disabled user) — so access ends within one access-token TTL.
func (s *oauthServer) tokenRefresh(w http.ResponseWriter, r *http.Request) {
	presented := r.PostFormValue("refresh_token")
	clientID := r.PostFormValue("client_id")
	if presented == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	// Single-use: atomically read + delete. A replayed (already-rotated)
	// token misses here and is rejected — basic reuse detection.
	rt, err := s.store.PopRefresh(r.Context(), hashTokenB64(presented))
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh_token is unknown, already used, or expired")
		return
	}
	if time.Now().After(rt.Expires) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh_token has expired; re-authenticate")
		return
	}
	if clientID != "" && rt.ClientID != clientID {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh_token was issued to a different client")
		return
	}
	if clientID == "" {
		// A public client is expected to name itself here, and the token is
		// then bound to it by the check above. It is not required yet: this
		// line is how we learn which clients leave it out before it is.
		log.Printf("tokenRefresh: no client_id presented (token was issued to client=%s); accepted", rt.ClientID)
	}

	// Recover the upstream Cognito refresh token and re-authenticate.
	cognitoRefresh, derr := s.crypter.Decrypt(r.Context(), rt.CognitoRefreshEnc)
	if derr != nil {
		log.Printf("tokenRefresh: decrypt cognito refresh token failed for %s: %v", rt.UserEmail, derr)
		oauthError(w, http.StatusBadRequest, "invalid_grant", "could not refresh session; re-authenticate")
		return
	}
	claims, cerr := s.refreshCognito(r.Context(), rt.CognitoApp, cognitoRefresh)
	if cerr != nil {
		// The most common cause here is exactly what we want: the user was
		// disabled / signed out globally / their Cognito refresh token was
		// revoked. Do not resurrect the session.
		log.Printf("tokenRefresh: cognito refresh rejected for %s (revoked/disabled/expired): %v", rt.UserEmail, cerr)
		oauthError(w, http.StatusBadRequest, "invalid_grant", "session is no longer valid; re-authenticate")
		return
	}

	sub := claims.Sub
	if sub == "" {
		sub = rt.UserSubject
	}
	email := claims.Email
	if email == "" {
		email = rt.UserEmail
	}

	// Re-resolve org memberships so grants/revocations at the org level
	// take effect on refresh. Fall back to the last-known set on a
	// transient DocumentDB error rather than dropping a live user.
	orgIDs, oerr := s.userOrgs(r.Context(), sub, email)
	if oerr != nil {
		log.Printf("tokenRefresh: resolveUserOrgs failed for %s; using last-known %d orgs: %v", email, len(rt.OrganizationIDs), oerr)
		orgIDs = rt.OrganizationIDs
	}

	// The scopes are the ones this session was approved with, carried from
	// refresh to refresh. A `scope` parameter on this request is not read:
	// a refresh never adds a scope, so a session approved without
	// buildpulse.jobs.exec gets it only by signing in and approving again.
	scope := s.stillGranted(rt.Scope)

	// The sandbox grant is decided again on every refresh. Unlike the org
	// list above it does not fall back to the last known answer: a session
	// that can spend money is minted only on a fresh yes. A refresh token
	// with no surface recorded holds no grant.
	sandboxOrgID := s.sandboxGrantFor(r.Context(), rt.Surface, rt.SandboxOrgID, sub, email, orgIDs)

	// A refresh token minted before sessions carried a surface has none. If
	// its client's redirect URIs are ChatGPT's, the session is a ChatGPT
	// session and is served the pinned ChatGPT surface (surface.go); the
	// surface is written forward on the session and the rotated token.
	if rt.Surface == "" {
		if surface, serr := surfaceOfClient(r.Context(), s.store, rt.ClientID); serr != nil {
			log.Printf("tokenRefresh: client lookup for the surface failed (client=%s): %v", rt.ClientID, serr)
		} else if surface == surfaceChatGPT {
			rt.Surface = surface
		}
	}

	accessToken := randomHex(20)
	if perr := s.persistSession(r.Context(), accessToken, mcpSession{
		UserSubject: sub, UserEmail: email, OrganizationIDs: orgIDs,
		Scopes:   scopeList(scope),
		ClientID: rt.ClientID, Surface: rt.Surface, SandboxOrgID: sandboxOrgID,
	}, accessTokenTTL); perr != nil {
		// Best-effort, same as the code grant: return the token anyway;
		// the downstream 401 (if any) is the actionable surface.
		log.Printf("tokenRefresh: persistMCPSession failed for %s: %v", email, perr)
	} else {
		log.Printf("tokenRefresh: refreshed session for %s (%d orgs) surface=%s sandbox=%t", email, len(orgIDs), rt.Surface, sandboxOrgID != "")
	}

	resp := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(accessTokenTTL.Seconds()),
		"scope":        grantedScope(scope, sandboxOrgID != ""),
	}

	// Rotate: mint a new refresh token carrying the SAME upstream Cognito
	// ciphertext (Cognito does not rotate its refresh token on use) and
	// the SAME absolute expiry (the 30-day window is measured from the
	// original login and does not extend). If we can't persist it the
	// client keeps a working access token but loses silent refresh — a
	// graceful, rare degradation, never worse than pre-feature behavior.
	newRefresh := randomHex(32)
	if perr := s.store.PutRefresh(r.Context(), &refreshToken{
		HashedToken:       hashTokenB64(newRefresh),
		ClientID:          rt.ClientID,
		Scope:             scope,
		UserSubject:       sub,
		UserEmail:         email,
		OrganizationIDs:   orgIDs,
		CognitoRefreshEnc: rt.CognitoRefreshEnc,
		Expires:           rt.Expires,
		Surface:           rt.Surface,
		SandboxOrgID:      rt.SandboxOrgID,
		CognitoApp:        rt.CognitoApp,
	}); perr != nil {
		log.Printf("tokenRefresh: PutRefresh(rotated) failed for %s: %v (no refresh_token returned)", email, perr)
	} else {
		resp["refresh_token"] = newRefresh
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// metadata returns the RFC 8414 / RFC 7591 discovery document. MCP
// clients (Claude.ai, ChatGPT) fetch this from
// /.well-known/oauth-authorization-server to learn endpoint URLs and
// supported capabilities.
func (s *oauthServer) metadata(w http.ResponseWriter, r *http.Request) {
	configured := s.cognitoDomain != "" && s.cognitoClientID != ""

	doc := map[string]any{
		"issuer":                                     s.issuer,
		"authorization_endpoint":                     s.issuer + "/oauth/authorize",
		"token_endpoint":                             s.issuer + "/oauth/token",
		"revocation_endpoint":                        s.issuer + "/oauth/revoke",
		"registration_endpoint":                      s.issuer + "/oauth/register",
		"response_types_supported":                   []string{"code"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      []string{"none"},
		"revocation_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                           s.scopes(),
		"service_documentation":                      "https://platform.buildpulse.io/docs/mcp",
	}
	if !configured {
		// Surface the misconfiguration in-band so Anthropic Connectors
		// won't list a half-working server.
		doc["x-buildpulse-oauth-status"] = "unconfigured"
		doc["x-buildpulse-oauth-fallback"] = "Use `Authorization: Bearer <BuildPulse API token>` directly (either `bp_<64-hex>` or legacy `<40-hex>` shape) until COGNITO_DOMAIN and COGNITO_CLIENT_ID are set."
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

// (LookupToken / s.tokens removed — the in-process token map was
// redundant once mcpSessions in DocumentDB became the source of
// truth. platform-api's auth middleware reads mcpSessions on every
// /api call; nothing in the MCP HTTP path needed a local cache.)

// --- Cognito glue --------------------------------------------------------

type cognitoIDClaims struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
}

// exchangeCognitoCode posts to Cognito's /oauth2/token endpoint with the
// code+grant_type=authorization_code and returns the parsed `sub`/`email`
// claims from the returned id_token AND the returned refresh_token.
//
// Cognito returns a refresh_token on the authorization_code grant for any
// app client with refresh enabled (mcp_client's refresh_token_validity is
// 30 days) — no `offline_access` scope is required, unlike generic OIDC.
//
// We do NOT validate the id_token signature here; we trust that the TLS
// connection to Cognito + the freshly-minted code-exchange authenticates
// this leg. For a hardened deploy, swap to a JWKS-based verification
// against Cognito's published JWKS endpoint.
func (s *oauthServer) exchangeCognitoCode(_ /* ctx */ interface{}, app, code, verifier string) (*cognitoIDClaims, string, error) {
	clientID, _ := s.cognitoClient(app)
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"client_id":    {clientID},
		"code":         {code},
		"redirect_uri": {s.issuer + defaultRedirectPath},
	}
	if app == cognitoAppSSO {
		if verifier == "" {
			return nil, "", errors.New("missing PKCE verifier for the SSO sign-in")
		}
		form.Set("code_verifier", verifier)
	}
	body, err := s.postCognitoToken(app, form)
	if err != nil {
		return nil, "", err
	}
	if body.IDToken == "" {
		return nil, "", errors.New("cognito returned no id_token")
	}
	claims, err := parseIDTokenClaims(body.IDToken)
	if err != nil {
		return nil, "", err
	}
	return claims, body.RefreshToken, nil
}

// refreshCognito posts grant_type=refresh_token to Cognito's /oauth2/token
// endpoint using the stored upstream refresh token and returns the parsed
// claims from the freshly-minted id_token. A non-200 here is the
// revocation signal (disabled user, global sign-out, expired/rotated
// refresh token) — the caller turns it into invalid_grant.
//
// Note: Cognito does NOT return a new refresh_token on this grant, so the
// caller keeps reusing the stored one (its 30-day window is fixed from the
// original login and does not roll forward).
func (s *oauthServer) refreshCognito(_ /* ctx */ interface{}, app, refreshToken string) (*cognitoIDClaims, error) {
	clientID, _ := s.cognitoClient(app)
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
	}
	body, err := s.postCognitoToken(app, form)
	if err != nil {
		return nil, err
	}
	if body.IDToken == "" {
		return nil, errors.New("cognito refresh returned no id_token")
	}
	return parseIDTokenClaims(body.IDToken)
}

// cognitoTokenResponse is the subset of Cognito's /oauth2/token response
// we consume. access_token is intentionally ignored — we mint our own
// mcpSession token instead.
type cognitoTokenResponse struct {
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
}

// postCognitoToken POSTs a form to Cognito's /oauth2/token endpoint with
// the confidential-client Basic auth (when a secret is configured) and
// decodes the response. Shared by the code-exchange and refresh grants.
func (s *oauthServer) postCognitoToken(app string, form url.Values) (*cognitoTokenResponse, error) {
	clientID, secret := s.cognitoClient(app)
	req, err := http.NewRequest("POST", s.cognitoDomain+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	}

	resp, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("cognito returned status %d", resp.StatusCode)
	}

	var body cognitoTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return &body, nil
}

// parseIDTokenClaims decodes the claims segment of a Cognito id_token
// (JWT). It does NOT verify the signature — see exchangeCognitoCode for
// the trust rationale.
func parseIDTokenClaims(idToken string) (*cognitoIDClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("id_token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("base64 decode id_token payload: %w", err)
	}
	var claims cognitoIDClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("decode id_token claims: %w", err)
	}
	if claims.Sub == "" {
		return nil, errors.New("id_token has no `sub` claim")
	}
	return &claims, nil
}

// --- helpers --------------------------------------------------------------

// verifyPKCE returns true iff base64url(sha256(verifier)) == challenge.
// Per RFC 7636 §4.6, no padding is used in the base64url encoding.
func verifyPKCE(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtleConstantTimeEq(computed, challenge)
}

// subtleConstantTimeEq does a length-independent byte-equality check
// to defeat timing side channels. Inputs are short ASCII so reaching
// for crypto/subtle directly is fine but this keeps it inline.
func subtleConstantTimeEq(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// hashTokenB64 returns base64(sha256(token)) — the SAME scheme
// platform-api's auth middleware uses to look up mcpSessions
// (hashTokenB64 in platform-api/internal/middleware/auth.go) and the
// scheme we use to key refresh tokens in the Store. Standard base64
// (with padding), NOT url-safe.
func hashTokenB64(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand should never fail; if it does, panic so the
		// caller doesn't get a deterministic token.
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(buf)
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

func defaultIfEmpty(s, fallback []string) []string {
	if len(s) == 0 {
		return fallback
	}
	return s
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":             code,
		"error_description": description,
	})
}

func envOr(key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

// getenv is a wrapper to make this file unit-testable without
// monkey-patching os.Getenv. main.go calls os.Getenv directly; here
// we go through a small indirection.
var getenv = func(key string) string {
	return osGetenv(key)
}
