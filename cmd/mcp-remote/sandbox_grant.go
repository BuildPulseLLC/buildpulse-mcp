package main

// The sandbox grant: how an OAuth session (a chat connector) comes to hold
// the agent sandbox tools.
//
// The read tools need nothing but a signed-in user. Sandboxes cost money, so
// an OAuth session gets them only when all of this is true:
//
//  1. The operator's switch for the client's surface is on (sandboxPolicy).
//  2. The user is an owner or admin of at least one organization, the same
//     roles that may create an API token with the sandbox:write scope.
//  3. On the consent screen the user picked "Allow sandboxes, charged to
//     <organization>". The default choice is read access only, and the
//     organization charged is named by a person, never chosen by a model at
//     call time.
//
// The grant is then written on the session (mcpSessions.scopes and
// sandboxOrganizationId), which is what the Platform API checks on every
// sandbox call. Nothing here trusts the client's requested scope: asking for
// sandbox:write changes nothing without the choice on the consent screen.
//
// A surface is decided by where the authorization code is delivered (the
// redirect URI's host), never by client_name: a client cannot receive a code
// on a host it does not control, so a ChatGPT connector cannot present
// itself as another surface, and nothing else can land a code on ChatGPT's
// callback.

import (
	"net/url"
	"strings"
)

const (
	// sandboxScope is the OAuth scope a session with the grant carries, and
	// the value the Platform API looks for in mcpSessions.scopes. The same
	// string as the API token scope.
	sandboxScope = "sandbox:write"

	surfaceGeneral = "general"
	surfaceChatGPT = "chatgpt"

	// What the consent screen promises about a sandbox this session starts.
	// The MCP tools apply them (internal/mcpserver/tools_sandboxes.go) and the
	// Platform API enforces the same numbers for every OAuth session.
	consentDefaultCapUSD   = "0.25"
	consentMaxCapUSD       = "25"
	consentDefaultLifetime = "60 minutes"
)

// chatGPTRedirectDomains are the hosts ChatGPT connectors and the OpenAI
// plugin portal receive authorization codes on.
var chatGPTRedirectDomains = []string{"chatgpt.com", "openai.com"}

// clientSurface names the client family behind a redirect URI: chatgpt for
// ChatGPT's own callback hosts, general for everything else (Claude, Cursor,
// local MCP clients on loopback, any other MCP client).
func clientSurface(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return surfaceGeneral
	}
	host := strings.ToLower(u.Hostname())
	for _, d := range chatGPTRedirectDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return surfaceChatGPT
		}
	}
	return surfaceGeneral
}

// sandboxPolicy is the operator's switches (sandboxPolicyFromEnv).
type sandboxPolicy struct {
	// Off: MCP_SANDBOX_TOOLS=off. Nobody is offered sandboxes, whatever the
	// other two say.
	Off bool
	// OAuth: MCP_SANDBOX_TOOLS_OAUTH=true. OAuth sessions from general MCP
	// clients may be offered the grant.
	OAuth bool
	// ChatGPT: MCP_SANDBOX_TOOLS_CHATGPT=true. OAuth sessions from ChatGPT
	// may be offered the grant. Separate so the surface a plugin review
	// covers stays read-only until the operator turns it on.
	ChatGPT bool
}

// offered reports whether an OAuth session on surface may be offered the
// sandbox grant. An unknown or empty surface is never offered.
func (p sandboxPolicy) offered(surface string) bool {
	if p.Off {
		return false
	}
	switch surface {
	case surfaceGeneral:
		return p.OAuth
	case surfaceChatGPT:
		return p.ChatGPT
	}
	return false
}

// anyOAuth reports whether any OAuth session can hold the grant, so the
// server should ask the Platform API about sessions at all.
func (p sandboxPolicy) anyOAuth() bool {
	return !p.Off && (p.OAuth || p.ChatGPT)
}

// sandboxPolicyFromEnv reads the three switches. Only the exact words turn
// something on or off: a typo must not read as a switch.
//
//	MCP_SANDBOX_TOOLS=off           no session is offered the sandbox tools
//	MCP_SANDBOX_TOOLS_OAUTH=true    OAuth sessions from general MCP clients
//	                                may be offered the sandbox grant
//	MCP_SANDBOX_TOOLS_CHATGPT=true  OAuth sessions from ChatGPT may be too
func sandboxPolicyFromEnv(getenv func(string) string) sandboxPolicy {
	is := func(key, want string) bool {
		return strings.EqualFold(strings.TrimSpace(getenv(key)), want)
	}
	return sandboxPolicy{
		Off:     is("MCP_SANDBOX_TOOLS", "off"),
		OAuth:   is("MCP_SANDBOX_TOOLS_OAUTH", "true"),
		ChatGPT: is("MCP_SANDBOX_TOOLS_CHATGPT", "true"),
	}
}

// sandboxOrg is an organization the user may charge sandboxes to.
type sandboxOrg struct {
	ID   string `dynamodbav:"id"`
	Name string `dynamodbav:"name"`
}

// sandboxOrgByID finds id among orgs.
func sandboxOrgByID(orgs []sandboxOrg, id string) (sandboxOrg, bool) {
	for _, o := range orgs {
		if o.ID == id {
			return o, true
		}
	}
	return sandboxOrg{}, false
}

// grantedScope is the scope string a token response reports: the scope the
// client was issued, plus sandbox:write when the session holds the grant.
func grantedScope(base string, sandbox bool) string {
	fields := []string{}
	for _, f := range strings.Fields(base) {
		if f != sandboxScope {
			fields = append(fields, f)
		}
	}
	if sandbox {
		fields = append(fields, sandboxScope)
	}
	return strings.Join(fields, " ")
}

// mcpSession is what persistMCPSession writes for one access token.
type mcpSession struct {
	UserSubject     string
	UserEmail       string
	OrganizationIDs []string
	// Scopes are the OAuth scopes the person approved (oauth_scope.go),
	// stored as mcpSessions.scopes. sandbox:write is never taken from here:
	// sessionDocument adds it only for a session with SandboxOrgID.
	Scopes []string
	// ClientID and Surface say which client the session belongs to (audit).
	ClientID string
	Surface  string
	// SandboxOrgID, when set, is the organization this session may run
	// sandboxes in and charge: the sandbox grant.
	SandboxOrgID string
}
