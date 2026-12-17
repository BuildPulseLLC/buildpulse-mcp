package main

// User consent for dynamically registered OAuth clients.
//
// Why this exists: /oauth/register is an open RFC 7591 endpoint, because
// the MCP authorization spec expects MCP clients (Claude Code, Antigravity,
// Cursor, ...) to self-register — we cannot allowlist clients we have never
// seen. That makes the consent screen the control that keeps open
// registration safe: anyone can mint a client_id pointing at a redirect URI
// they own, so the only thing standing between a crafted /authorize link and
// a victim's authorization code is an explicit, human decision.
//
// Placement matters. Consent is collected AFTER the Cognito hop, not before:
// at that point we know *who* is being asked, so the page can name the
// account whose CI data is about to be shared. It also closes the silent
// pass-through — previously a victim with a live Cognito session was bounced
// straight through the Hosted UI and back out to the client's redirect URI
// with a code attached, without ever seeing a BuildPulse screen.

import (
	"context"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// consentPrefix namespaces consent-stage records inside the existing
	// pending table. The Cognito hop keys that table by its internal
	// state; prefixing keeps the two stages from ever colliding without
	// needing a fourth DynamoDB table (and the Terraform to go with it).
	consentPrefix = "consent:"

	// consentTTL is how long the user has to decide. Matches the
	// pending table's own 15-minute window: a person reading a security
	// prompt can easily take more than a few minutes, and having the
	// approval die underneath them is worse than the marginal exposure
	// of a slightly longer window. Abandoned decisions are swept by the
	// table TTL either way.
	consentTTL = 15 * time.Minute
)

// consentPage is rendered straight from /oauth/callback. Everything
// interpolated here is attacker-controlled (client_name and redirect_uri
// come from unauthenticated registration), so this is html/template, never
// fmt.Sprintf into HTML.
var consentPage = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize access &middot; BuildPulse</title>
<style>
  :root { color-scheme: light dark; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#f4f5f7; font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
         color:#14171f; padding:24px; box-sizing:border-box; }
  .card { background:#fff; max-width:460px; width:100%; border-radius:12px; padding:32px;
          box-shadow:0 1px 3px rgba(0,0,0,.08),0 8px 24px rgba(0,0,0,.06); box-sizing:border-box; }
  h1 { font-size:20px; margin:0 0 4px; letter-spacing:-.01em; }
  .sub { color:#5b6270; margin:0 0 24px; font-size:14px; }
  .warn { background:#fff8e6; border:1px solid #f0d491; border-radius:8px; padding:12px 14px;
          font-size:13px; color:#6b4e00; margin:0 0 20px; }
  .note { background:#f0f4fb; border:1px solid #c9d8ef; border-radius:8px; padding:12px 14px;
          font-size:13px; color:#2f4668; margin:0 0 20px; }
  dl { margin:0 0 24px; padding:16px; background:#f7f8fa; border-radius:8px; font-size:13px; }
  dt { color:#5b6270; margin-bottom:2px; }
  dd { margin:0 0 12px; font-weight:600; word-break:break-all; }
  dd:last-of-type { margin-bottom:0; }
  ul { margin:0 0 24px; padding-left:20px; font-size:14px; color:#2d3341; }
  li { margin-bottom:4px; }
  fieldset { margin:0 0 24px; padding:14px 16px 12px; border:1px solid #d3d7de; border-radius:8px; font-size:13px; }
  legend { padding:0 6px; font-weight:600; font-size:13px; }
  fieldset p { margin:0 0 12px; color:#2d3341; }
  fieldset label { display:block; margin:0 0 8px; font-size:14px; cursor:pointer; }
  fieldset input { margin:0 8px 0 0; }
  fieldset .fine { margin:10px 0 0; color:#5b6270; font-size:12px; }
  .row { display:flex; gap:12px; }
  button { flex:1; padding:11px 16px; font-size:14px; font-weight:600; border-radius:8px;
           cursor:pointer; font-family:inherit; border:1px solid transparent; }
  .deny { background:#fff; border-color:#d3d7de; color:#2d3341; }
  .allow { background:#1f6feb; color:#fff; }
  .deny:hover { background:#f4f5f7; }
  .allow:hover { background:#1a5fd0; }
  @media (prefers-color-scheme: dark) {
    body { background:#0f1116; color:#e6e8ec; }
    .card { background:#181b22; box-shadow:none; border:1px solid #272b35; }
    .sub, dt { color:#9aa2b1; }
    dl { background:#1f232b; }
    ul { color:#c9cede; }
    fieldset { border-color:#3a404d; }
    fieldset p { color:#c9cede; }
    fieldset .fine { color:#9aa2b1; }
    .warn { background:#2a2312; border-color:#5c4a12; color:#e8cf8a; }
    .note { background:#141c28; border-color:#27384f; color:#9db6d8; }
    .deny { background:#1f232b; border-color:#3a404d; color:#e6e8ec; }
    .deny:hover { background:#272b35; }
  }
</style>
</head>
<body>
  <div class="card">
    <h1>Authorize access</h1>
    <p class="sub"><strong>{{.ClientName}}</strong> wants to read BuildPulse data{{if .JobExec}} and run commands in your running CI jobs{{end}} for <strong>{{.UserEmail}}</strong>.</p>

    {{if .Recognised}}
    <div class="note">
      This looks like <strong>{{.DestLabel}}</strong>. Approve it only if you started this connection yourself.
    </div>
    {{else}}
    <div class="warn">
      This application registered itself and has <strong>not</strong> been verified by BuildPulse.
      Approve it only if you started this connection yourself.
    </div>
    {{end}}

    <dl>
      <dt>Application</dt><dd>{{.ClientName}}</dd>
      <dt>Will send your data to</dt><dd>{{.RedirectURI}}</dd>
      <dt>Signed in as</dt><dd>{{.UserEmail}}</dd>
    </dl>

    <ul>
      <li>Read your organizations and repositories</li>
      <li>Read test results, flaky tests, failures and coverage</li>
      {{- if .JobExec}}
      <li><strong>Run commands inside your running CI jobs, as you</strong></li>
      {{- end}}
    </ul>

    <form method="POST" action="/oauth/consent">
      <input type="hidden" name="consent_key" value="{{.ConsentKey}}">
      {{if .SandboxOrgs}}
      <fieldset>
        <legend>Sandboxes: optional, costs money</legend>
        <p><strong>{{.ClientName}}</strong> can also create BuildPulse sandboxes: Linux machines it rents to run code.
          A running sandbox is billed per second to the organization's payment card.
          Each sandbox this application starts is paused once it has cost ${{.DefaultCapUSD}}, unless a higher limit is asked for
          (never more than ${{.MaxCapUSD}} for one sandbox), and is deleted after {{.DefaultLifetime}} unless another lifetime is asked for.
          It can run more than one sandbox at a time.</p>
        <label><input type="radio" name="sandbox_org" value="" checked>No sandboxes. Read access only.</label>
        {{range .SandboxOrgs}}
        <label><input type="radio" name="sandbox_org" value="{{.ID}}">Allow sandboxes, charged to <strong>{{.Name}}</strong></label>
        {{end}}
        <p class="fine">Listed: the organizations where you are an owner or admin. Rates are on buildpulse.io/pricing.
          Disconnect the application to take this access away.</p>
      </fieldset>
      {{end}}
      <div class="row">
        <button type="submit" name="action" value="deny" class="deny">Cancel</button>
        <button type="submit" name="action" value="approve" class="allow">Allow access</button>
      </div>
    </form>
  </div>
</body>
</html>`))

// recognisedRedirectHosts maps a destination host to the product it belongs
// to. Matching is on the redirect URI's HOST and never on client_name,
// because the name is attacker-controlled — anyone can register themselves as
// "Google Antigravity" — while an attacker cannot make the authorization code
// land on a host they do not control. That asymmetry is the whole reason this
// is safe to do at all.
var recognisedRedirectHosts = map[string]string{
	"antigravity.google": "Google Antigravity",
	"claude.ai":          "Claude",
	"claude.com":         "Claude",
	"cursor.com":         "Cursor",
	"chatgpt.com":        "ChatGPT",
	"openai.com":         "ChatGPT",
}

// classifyDestination decides whether the consent page should warn.
//
// An unverified-client warning that fires on every legitimate connection
// teaches people to click through it, which costs us the warning exactly when
// it matters. So it is reserved for destinations we do not recognise.
//
// Loopback counts as recognised: the code is delivered to the user's own
// machine, so a remote attacker cannot receive it. An attacker who can already
// run a listener on the victim's computer has not gained anything here.
func classifyDestination(redirectURI string) (label string, recognised bool) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", false
	}
	host := strings.ToLower(u.Hostname())

	if isLoopbackHost(host) {
		return "an application running on your own computer", true
	}
	for domain, product := range recognisedRedirectHosts {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return product, true
		}
	}
	return "", false
}

type consentView struct {
	ClientName  string
	RedirectURI string
	UserEmail   string
	ConsentKey  string

	// Recognised suppresses the unverified warning; DestLabel names what the
	// destination was recognised as. See classifyDestination.
	Recognised bool
	DestLabel  string

	// JobExec is set when the client asked for the buildpulse.jobs.exec
	// scope: the page then says, in plain words, that approving lets the
	// application run commands in the person's running CI jobs.
	JobExec bool
	// SandboxOrgs, when non-empty, adds the sandbox choice: read access
	// only (the default), or sandboxes charged to one of these
	// organizations. Empty renders the page exactly as it was before the
	// sandbox grant existed. See sandbox_grant.go.
	SandboxOrgs []sandboxOrg
	// The caps the sandbox paragraph states; renderConsent fills them.
	DefaultCapUSD   string
	MaxCapUSD       string
	DefaultLifetime string
}

// consentCSP builds the consent page's policy.
//
// form-action needs care. Browsers enforce it not only on the form's action
// but on any redirect that FOLLOWS the submission, so a bare `form-action
// 'self'` silently kills the whole flow: the POST to /oauth/consent is
// same-origin and allowed, then the 302 carrying the authorization code to
// the client's redirect URI is blocked. The user sees the Allow button do
// nothing, with only a console violation to explain it — and since every
// local MCP client redirects to http://localhost:<port>, that is every
// customer.
//
// So the client's own redirect origin is allowed explicitly. That keeps the
// directive meaningful (submissions can still only reach us or the one
// destination already shown on the page) instead of dropping it.
func consentCSP(redirectURI string) string {
	const base = "frame-ancestors 'none'; default-src 'none'; style-src 'unsafe-inline'"

	origin := formActionOrigin(redirectURI)
	if origin == "" {
		// Unparseable destination: omit form-action rather than ship a
		// policy that breaks the redirect. The redirect URI was already
		// validated at registration and re-checked at approval.
		return base
	}
	return base + "; form-action 'self' " + origin
}

// formActionOrigin reduces a redirect URI to the source expression CSP wants:
// scheme://host[:port] for http(s), or just the scheme for the private-use
// schemes native apps register (RFC 8252).
func formActionOrigin(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme == "" {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return ""
		}
		return u.Scheme + "://" + u.Host // Host retains the port
	default:
		return u.Scheme + ":"
	}
}

// renderConsent writes the interstitial. The page carries no cookie and no
// ambient authority — the only thing that authorizes the subsequent POST is
// the single-use ConsentKey in the form — but it is still framed-denied so a
// malicious page cannot overlay it and harvest the click.
func renderConsent(w http.ResponseWriter, v consentView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", consentCSP(v.RedirectURI))
	w.Header().Set("Referrer-Policy", "no-referrer")
	v.DefaultCapUSD, v.MaxCapUSD, v.DefaultLifetime = consentDefaultCapUSD, consentMaxCapUSD, consentDefaultLifetime
	if err := consentPage.Execute(w, v); err != nil {
		log.Printf("consent: render failed: %v", err)
	}
}

// consentErrorPage is shown when a consent POST cannot proceed. These are
// browser navigations by a real person, so they get prose and a way forward
// rather than the JSON an API client would want.
var consentErrorPage = template.Must(template.New("consent-error").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} &middot; BuildPulse</title>
<style>
  :root { color-scheme: light dark; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#f4f5f7; font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
         color:#14171f; padding:24px; box-sizing:border-box; }
  .card { background:#fff; max-width:420px; width:100%; border-radius:12px; padding:32px;
          box-shadow:0 1px 3px rgba(0,0,0,.08),0 8px 24px rgba(0,0,0,.06); box-sizing:border-box; }
  h1 { font-size:19px; margin:0 0 10px; letter-spacing:-.01em; }
  p { margin:0; color:#5b6270; font-size:14px; }
  @media (prefers-color-scheme: dark) {
    body { background:#0f1116; color:#e6e8ec; }
    .card { background:#181b22; box-shadow:none; border:1px solid #272b35; }
    p { color:#9aa2b1; }
  }
</style>
</head>
<body><div class="card"><h1>{{.Title}}</h1><p>{{.Detail}}</p></div></body>
</html>`))

func renderConsentError(w http.ResponseWriter, title, detail string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusBadRequest)
	if err := consentErrorPage.Execute(w, struct{ Title, Detail string }{title, detail}); err != nil {
		log.Printf("consent: render error page failed: %v", err)
	}
}

// consent handles the user's decision. Approve mints the authorization code
// that /oauth/callback used to mint unconditionally; deny returns the RFC
// 6749 §4.1.2.1 access_denied error to the client.
func (s *oauthServer) consent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "could not parse form body")
		return
	}
	key := r.PostFormValue("consent_key")
	if key == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "missing consent_key")
		return
	}

	// Single-use: the pop means a replayed or double-submitted form finds
	// nothing, so one approval can never mint two codes. This is also the
	// most common way a real person lands here — they approved, the
	// redirect went to the client, and they hit back and clicked again —
	// so it gets a readable page rather than a JSON blob.
	pending, err := s.store.PopPending(r.Context(), consentPrefix+key)
	if err != nil {
		renderConsentError(w, "This request has already been used",
			"Approvals can only be used once. If the application is still waiting, start the connection again from the app.")
		return
	}
	if time.Now().After(pending.Expires) {
		renderConsentError(w, "This request has expired",
			"Authorization requests are only valid for a short time. Start the connection again from the application.")
		return
	}

	// Re-check the redirect URI against the client's current registration.
	// The registration could have been replaced between /authorize and the
	// click; we refuse to emit a code to a URI that is not registered now.
	client, cerr := s.store.GetClient(r.Context(), pending.ClientID)
	if cerr != nil || !contains(client.RedirectURIs, pending.RedirectURI) {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri is no longer registered for this client")
		return
	}

	if r.PostFormValue("action") != "approve" {
		log.Printf("consent: denied by user sub=%s client=%s", pending.UserSubject, pending.ClientID)
		handOffToClient(w, r, appendQuery(pending.RedirectURI, url.Values{
			"error":             {"access_denied"},
			"error_description": {"the user denied the authorization request"},
			"state":             {pending.OriginalState},
		}))
		return
	}

	// The sandbox choice. Empty (the default radio, or a page that showed no
	// choice) is read access only. Anything else must be an organization
	// this very screen offered, on a surface the operator still has open: a
	// value the page never showed refuses the whole approval, so a tampered
	// form can neither add spending nor move it to another organization.
	sandboxOrgID := ""
	if choice := r.PostFormValue("sandbox_org"); choice != "" {
		org, offered := sandboxOrgByID(pending.SandboxOrgs, choice)
		if !offered || !s.sandbox.offered(pending.Surface) {
			log.Printf("consent: refused sandbox choice not on the screen sub=%s client=%s", pending.UserSubject, pending.ClientID)
			renderConsentError(w, "That choice is not available",
				"The sandbox option you sent was not offered for this connection. Start the connection again from the application.")
			return
		}
		sandboxOrgID = org.ID
	}

	code := randomHex(32)
	if err := s.store.PutCode(r.Context(), &authorizationCode{
		Code:              code,
		ClientID:          pending.ClientID,
		RedirectURI:       pending.RedirectURI,
		CodeChallenge:     pending.CodeChallenge,
		Scope:             pending.Scope,
		UserSubject:       pending.UserSubject,
		UserEmail:         pending.UserEmail,
		OrganizationIDs:   pending.OrganizationIDs,
		CognitoRefreshEnc: pending.CognitoRefreshEnc,
		Expires:           time.Now().Add(authCodeTTL),
		Surface:           pending.Surface,
		SandboxOrgID:      sandboxOrgID,
		CognitoApp:        pending.CognitoApp,
	}); err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to persist authorization code")
		return
	}

	log.Printf("consent: approved sub=%s client=%s (%s) scope=%q surface=%s sandbox_org=%q", pending.UserSubject, pending.ClientID, pending.ClientName, pending.Scope, pending.Surface, sandboxOrgID)
	handOffToClient(w, r, appendQuery(pending.RedirectURI, url.Values{
		"code":  {code},
		"state": {pending.OriginalState},
	}))
}

// handOffToClient sends the browser to the client's redirect URI with the
// decision attached.
//
// For a web client (an https redirect URI) it does NOT answer the consent
// POST with a 302. Browsers enforce the consent page's form-action on every
// hop of the redirect chain that follows a form submission, not only the
// first. consentCSP allows the client's own redirect origin, but a web client
// is free to forward its callback to another origin of its own, and that
// second hop is blocked with no error page: the user clicks "Allow access"
// and the tab simply stays put, with the code issued and never redeemed.
// The OpenAI plugin portal does this (its callback is registered on
// chatgpt.com). We cannot list every origin a client may forward to, so the
// POST ends in a 200 page that navigates by meta refresh instead. That is a
// new navigation, not part of the form submission, so form-action no longer
// applies to anything downstream of it.
//
// Loopback http and private-use scheme redirects (every local MCP client)
// keep the plain 302: they end at the first hop, which form-action already
// allows, and a meta refresh to a custom scheme is not reliable everywhere.
func handOffToClient(w http.ResponseWriter, r *http.Request, dest string) {
	u, err := url.Parse(dest)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		http.Redirect(w, r, dest, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusOK)
	if err := handOffPage.Execute(w, struct{ Dest string }{dest}); err != nil {
		log.Printf("consent: render hand-off page failed: %v", err)
	}
}

// handOffPage carries no script (default-src 'none' forbids it): the meta
// refresh does the navigation and the link is the fallback.
var handOffPage = template.Must(template.New("handoff").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url={{.Dest}}">
<title>Returning to the application · BuildPulse</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:#0f1115; color:#e6e8ee; }
  .card { max-width:420px; padding:28px; border:1px solid #262a33; border-radius:10px; background:#171a21; }
  h1 { font-size:18px; margin:0 0 8px; }
  p { color:#9aa2b1; margin:0; }
  a { color:#7aa2ff; }
</style>
</head>
<body><div class="card"><h1>Returning to the application</h1>
<p>If nothing happens, <a id="continue" href="{{.Dest}}" rel="noreferrer">continue</a>.</p></div></body>
</html>`))

// stashConsent persists the post-authentication state that the consent POST
// needs, and returns the single-use key that ties the rendered form to it.
func (s *oauthServer) stashConsent(ctx context.Context, p *pendingAuth) (string, error) {
	key := randomHex(32)
	p.Expires = time.Now().Add(consentTTL)
	if err := s.store.PutPending(ctx, consentPrefix+key, p); err != nil {
		return "", fmt.Errorf("persist consent: %w", err)
	}
	return key, nil
}

// appendQuery adds params to a redirect URI, preserving any query string the
// client registered. Replaces the hand-rolled "?" / "&" concatenation that
// the callback used to do inline.
func appendQuery(redirectURI string, params url.Values) string {
	sep := "?"
	if strings.Contains(redirectURI, "?") {
		sep = "&"
	}
	return redirectURI + sep + params.Encode()
}
