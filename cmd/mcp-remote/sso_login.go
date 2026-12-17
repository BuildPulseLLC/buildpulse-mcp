package main

// Single sign-on routing for the hosted MCP login.
//
// Why this exists. BuildPulse organizations can require SSO for their email
// domain (web-client "Require SSO"). The pre-token-generation Lambda refuses
// any password or social sign-in by such a user, but this server used to send
// everybody to the Cognito hosted UI with no identity_provider, so a person on
// an enforced domain met a password form that could never work (and, before
// the Lambda was fixed, one that could be used to skip the IdP).
//
// What it does. When COGNITO_SSO_CLIENT_ID is set, /oauth/authorize first asks
// for the person's email (or takes OIDC login_hint). The domain is looked up
// exactly the way web-client's "Sign in with SSO" box does it
// (findSsoProviderForEmail in web-client/src/app/_services/ssoConnections.ts):
//
//	verifiedDomains {domain}  ->  ssoConnections {id, status: "active"}
//	-> cognitoProviderName ("sso-<24 hex>"), enforceSso
//
// A domain that REQUIRES SSO (enforceSso) is sent to the Cognito hosted UI with
// identity_provider=<provider>, i.e. straight to the organization's IdP. Anything
// else (no row, connection not active, SSO not required, lookup error, rate
// limit) takes the old path unchanged. Failing back to the old path is safe: it
// is not the security boundary, the Lambdas are.
//
// Which Cognito app client. The per-organization sso- providers are added at
// runtime to the WEB app client's supported providers only
// (web-client ssoProvisioning.ts), and Cognito refuses a provider that is not
// on the signing-in client's list at the IdP callback. The MCP app client is
// confidential, lists COGNITO (the hosted password form) and cannot list them.
// So the SSO leg uses the web app client, a public client, with PKCE:
// COGNITO_SSO_CLIENT_ID, whose callback list must include this server's
// /oauth/callback (environment cognito.tf). pending/code/refresh records carry
// which client signed the user in (cognitoAppSSO) so the code exchange and the
// refresh use the matching client. The Lambda trusts the web client for
// native-username users on enforced domains and does NOT trust the MCP client.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	envCognitoSSOClientID = "COGNITO_SSO_CLIENT_ID"
	// MCP_SSO_LOGIN=off switches the email step off even when the client id
	// is configured (kill switch). Any other value, or unset, leaves it on.
	envSSOLogin = "MCP_SSO_LOGIN"

	// cognitoAppSSO tags pending, code and refresh records whose upstream
	// Cognito sign-in used the SSO (web, public, PKCE) app client. The empty
	// tag is the original confidential MCP client.
	cognitoAppSSO = "sso"

	ssoLookupPerIP      = 10
	ssoLookupWindow     = time.Minute
	ssoLookupMinLatency = 300 * time.Millisecond
	ssoLookupTimeout    = 3 * time.Second
	maxLoginFormFields  = 24
	maxLoginFieldBytes  = 4096
)

// Provider names are created by web-client as sso-<24 lowercase hex>. Nothing
// else is ever put in identity_provider.
var ssoProviderName = regexp.MustCompile(`^sso-[0-9a-f]{24}$`)

// ssoRoute is the answer of the domain lookup.
type ssoRoute struct {
	Found    bool
	Enforced bool
	Provider string
}

// ssoLookupFunc resolves an email to its SSO route. Errors mean "unknown".
type ssoLookupFunc func(ctx context.Context, email string) (ssoRoute, error)

// ssoLoginEnabled reports whether the email step is on.
func (s *oauthServer) ssoLoginEnabled() bool {
	return s.cognitoSSOClientID != "" && !strings.EqualFold(strings.TrimSpace(envOr(envSSOLogin, "")), "off")
}

// ssoEmailDomain mirrors the domain normalization of web-client emailDomainOf
// and of the cognito-lambdas ssoEmailDomain: lowercase, text after the last
// "@", surrounding space and trailing dots removed, nothing with whitespace.
func ssoEmailDomain(email string) string {
	addr := strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndex(addr, "@")
	if at <= 0 {
		return ""
	}
	domain := strings.TrimRight(strings.TrimSpace(addr[at+1:]), ".")
	if domain == "" || strings.ContainsAny(domain, " \t\r\n") {
		return ""
	}
	return domain
}

// validLoginEmail is the cheap shape check applied before any lookup.
func validLoginEmail(raw string) (string, bool) {
	email := strings.TrimSpace(raw)
	if email == "" || len(email) > 254 || strings.ContainsAny(email, " \t\r\n<>,;") {
		return "", false
	}
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email {
		return "", false
	}
	if ssoEmailDomain(email) == "" || !strings.Contains(ssoEmailDomain(email), ".") {
		return "", false
	}
	return email, true
}

// lookupSSORoute is the DocumentDB implementation of ssoLookupFunc. It is the
// same read as web-client findSsoProviderForEmail: only an ACTIVE connection
// on a VERIFIED domain answers.
func lookupSSORoute(ctx context.Context, email string) (ssoRoute, error) {
	db := dbDatabase()
	if db == nil {
		return ssoRoute{}, errors.New("DocumentDB not configured")
	}
	domain := ssoEmailDomain(email)
	if domain == "" {
		return ssoRoute{}, nil
	}
	var verified struct {
		ConnectionID string `bson:"connectionId"`
		EnforceSSO   bool   `bson:"enforceSso"`
	}
	err := db.Collection("verifiedDomains").FindOne(ctx, bson.M{"domain": domain}).Decode(&verified)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return ssoRoute{}, nil
	}
	if err != nil {
		return ssoRoute{}, fmt.Errorf("verifiedDomains lookup: %w", err)
	}
	var conn struct {
		Status              string `bson:"status"`
		CognitoProviderName string `bson:"cognitoProviderName"`
	}
	err = db.Collection("ssoConnections").FindOne(ctx, bson.M{"id": verified.ConnectionID}).Decode(&conn)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return ssoRoute{}, nil
	}
	if err != nil {
		return ssoRoute{}, fmt.Errorf("ssoConnections lookup: %w", err)
	}
	if conn.Status != "active" {
		return ssoRoute{}, nil
	}
	return ssoRoute{Found: true, Enforced: verified.EnforceSSO, Provider: conn.CognitoProviderName}, nil
}

// loginStep is the outcome of looking at an /oauth/authorize request once it
// has passed validation.
type loginStep int

const (
	stepHosted loginStep = iota // old behaviour: hosted UI, no identity_provider
	stepSSO                     // hosted UI with identity_provider=<provider> on the SSO client
	stepAsk                     // show the email page
)

// decideLogin picks the next step. params are the merged form and query values
// of the authorize request. It never returns an error: every doubt resolves
// to the old path (stepHosted), which the Lambdas still police.
func (s *oauthServer) decideLogin(r *http.Request, params url.Values) (step loginStep, provider, notice string) {
	if !s.ssoLoginEnabled() {
		return stepHosted, "", ""
	}
	if params.Get("login_mode") == "other" {
		return stepHosted, "", ""
	}
	raw := params.Get("login_email")
	if raw == "" {
		raw = params.Get("login_hint")
	}
	if strings.TrimSpace(raw) == "" {
		return stepAsk, "", ""
	}
	email, ok := validLoginEmail(raw)
	if !ok {
		if params.Get("login_email") != "" {
			return stepAsk, "", "Enter a valid email address."
		}
		// A login_hint that is not an email (some clients send a username):
		// ask rather than guess.
		return stepAsk, "", ""
	}

	started := time.Now()
	defer func() {
		if rest := s.ssoMinLatency - time.Since(started); rest > 0 {
			time.Sleep(rest)
		}
	}()
	ip := clientIP(r)
	if s.ssoLimiter != nil && !s.ssoLimiter.allow(ip) {
		log.Printf("sso login: lookup rate limited ip=%s", ip)
		return stepAsk, "", "Too many attempts. Wait a minute and try again, or use another sign-in method."
	}
	ctx, cancel := context.WithTimeout(r.Context(), ssoLookupTimeout)
	defer cancel()
	route, err := s.ssoLookup(ctx, email)
	if err != nil {
		// Same as the web page: a database error reads as "not found".
		log.Printf("sso login: lookup failed domain=%s: %v", ssoEmailDomain(email), err)
		return stepHosted, "", ""
	}
	if !route.Found || !route.Enforced {
		return stepHosted, "", ""
	}
	if !ssoProviderName.MatchString(route.Provider) {
		log.Printf("sso login: refusing malformed provider name for domain=%s", ssoEmailDomain(email))
		return stepHosted, "", ""
	}
	log.Printf("sso login: routing domain=%s to its SSO provider", ssoEmailDomain(email))
	return stepSSO, route.Provider, ""
}

// pkcePair returns a fresh verifier and its S256 challenge.
func pkcePair() (verifier, challenge string) {
	verifier = randomHex(32)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// ssoAuthorizeURL is the Cognito URL for the SSO leg.
func (s *oauthServer) ssoAuthorizeURL(state, provider, challenge string) string {
	return s.cognitoDomain + "/oauth2/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {s.cognitoSSOClientID},
		"redirect_uri":          {s.issuer + defaultRedirectPath},
		"scope":                 {"openid email profile"},
		"state":                 {state},
		"identity_provider":     {provider},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
}

// cognitoClient returns the Cognito app client id and secret for a record tag.
func (s *oauthServer) cognitoClient(app string) (id, secret string) {
	if app == cognitoAppSSO {
		return s.cognitoSSOClientID, ""
	}
	return s.cognitoClientID, s.cognitoSecret
}

// ssoErrorCodes are the stable strings the Cognito triggers put in the error
// Cognito sends back to the callback (cognito-lambdas README "Error strings").
var ssoErrorCodes = []string{
	"SSO_REQUIRED", "SSO_DOMAIN_MISMATCH", "SSO_CONNECTION_INACTIVE",
	"SSO_SESSION_EXPIRED", "SSO_LOOKUP_FAILED", "SSO_SEAT_LIMIT",
}

// describeCognitoError turns the error Cognito sent to /oauth/callback into a
// fixed message for the client. Only a known code is echoed, never the raw
// text, because the raw text is attacker-influenced.
func describeCognitoError(errorDescription string) string {
	for _, code := range ssoErrorCodes {
		if strings.Contains(errorDescription, code) {
			if code == "SSO_REQUIRED" {
				return "SSO_REQUIRED: this account must sign in with its organization's single sign-on. Sign in through your organization's SSO, or use a BuildPulse API token."
			}
			return code + ": sign-in was refused"
		}
	}
	return "sign-in was not completed"
}

// loginField is one hidden input carried through the email page.
type loginField struct{ Name, Value string }

type loginPageView struct {
	Fields []loginField
	Notice string
	Email  string
}

// carryFields are the authorize parameters echoed into the email form. Only
// OAuth parameters travel; the login_* inputs of the form itself do not.
func carryFields(params url.Values) []loginField {
	var out []loginField
	names := make([]string, 0, len(params))
	for k := range params {
		if strings.HasPrefix(k, "login_") || k == "" {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if len(out) >= maxLoginFormFields {
			break
		}
		v := params.Get(k)
		if len(k) > 64 || len(v) > maxLoginFieldBytes {
			continue
		}
		out = append(out, loginField{Name: k, Value: v})
	}
	return out
}

var loginPage = template.Must(template.New("sso-login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in &middot; BuildPulse</title>
<style>
  :root { color-scheme: light dark; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#f4f5f7; font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
         color:#14171f; padding:24px; box-sizing:border-box; }
  .card { background:#fff; max-width:420px; width:100%; border-radius:12px; padding:32px;
          box-shadow:0 1px 3px rgba(0,0,0,.08),0 8px 24px rgba(0,0,0,.06); box-sizing:border-box; }
  h1 { font-size:20px; margin:0 0 4px; letter-spacing:-.01em; }
  .sub { color:#5b6270; margin:0 0 20px; font-size:14px; }
  .err { background:#fdecec; border:1px solid #f2b8b8; border-radius:8px; padding:10px 12px;
         font-size:13px; color:#7a1f1f; margin:0 0 16px; }
  label { display:block; font-size:13px; font-weight:600; margin:0 0 6px; }
  input[type=email] { width:100%; box-sizing:border-box; padding:10px 12px; font-size:15px; border-radius:8px;
         border:1px solid #d3d7de; font-family:inherit; margin:0 0 16px; background:#fff; color:inherit; }
  button { width:100%; padding:11px 16px; font-size:14px; font-weight:600; border-radius:8px;
           cursor:pointer; font-family:inherit; border:1px solid transparent; }
  .go { background:#1f6feb; color:#fff; margin:0 0 10px; }
  .go:hover { background:#1a5fd0; }
  .other { background:#fff; border-color:#d3d7de; color:#2d3341; }
  .other:hover { background:#f4f5f7; }
  .fine { margin:16px 0 0; font-size:12px; color:#5b6270; }
  @media (prefers-color-scheme: dark) {
    body { background:#0f1116; color:#e6e8ec; }
    .card { background:#181b22; box-shadow:none; border:1px solid #272b35; }
    .sub, .fine { color:#9aa2b1; }
    input[type=email] { background:#1f232b; border-color:#3a404d; }
    .other { background:#1f232b; border-color:#3a404d; color:#e6e8ec; }
    .other:hover { background:#272b35; }
    .err { background:#2a1414; border-color:#5c2222; color:#f0b4b4; }
  }
</style>
</head>
<body>
  <div class="card">
    <h1>Sign in to BuildPulse</h1>
    <p class="sub">Enter your work email. If your organization uses single sign-on you will go straight to it.</p>
    {{if .Notice}}<div class="err" role="alert">{{.Notice}}</div>{{end}}
    <form method="POST" action="/oauth/authorize">
      {{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
      {{end}}
      <label for="login_email">Email</label>
      <input id="login_email" type="email" name="login_email" value="{{.Email}}" autocomplete="email" autofocus>
      <button type="submit" class="go">Continue</button>
      <button type="submit" name="login_mode" value="other" formnovalidate class="other">Use another sign-in method</button>
    </form>
    <p class="fine">Google, GitHub, Bitbucket, Apple and password sign-in are under &ldquo;another sign-in method&rdquo;. Organizations that require single sign-on do not accept them.</p>
  </div>
</body>
</html>`))

// renderLoginPage writes the email step. It carries no cookie and no secret;
// the form posts back to /oauth/authorize, which validates everything again.
// There is deliberately no form-action restriction: the POST answers with a
// redirect to Cognito and from there to an IdP this server cannot list.
func renderLoginPage(w http.ResponseWriter, params url.Values, notice string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; default-src 'none'; style-src 'unsafe-inline'")
	if err := loginPage.Execute(w, loginPageView{
		Fields: carryFields(params),
		Notice: notice,
		Email:  strings.TrimSpace(params.Get("login_email")),
	}); err != nil {
		log.Printf("sso login: render failed: %v", err)
	}
}
