package main

import (
	"errors"
	"strings"
)

// Scope handling for /oauth/authorize.
//
// The scope a client asks for ends up stored with the authorization and
// echoed in every token response. It used to be kept exactly as sent, so a
// client could ask for anything and be told it got it. normalizeScope makes
// what is stored and reported the scopes this server actually has.
//
// A scope this server does not know is dropped, not refused. RFC 6749
// section 3.3 lets an authorization server grant less than was asked for as
// long as the token response says what was granted, which it does, and MCP
// clients routinely add scopes of their own (openid, offline_access). Only a
// scope string that is not one at all is an error.
//
// There are two scopes. buildpulse.read is the one every authorization
// carries. buildpulse.jobs.exec lets the session run commands inside the
// person's running CI jobs (the run_in_job tool). It is granted only when the
// client asked for it and the person approved a consent screen that says so,
// and only while the operator has run_in_job turned on (MCP_JOB_EXEC_TOOL=on):
// with the switch off this server neither advertises nor grants it, and a
// request for it is dropped like any other scope it does not have.

const (
	// maxScopeLen bounds the scope parameter; the supported set is tiny.
	maxScopeLen = 512
	// maxScopeTokens bounds how many scope values are looked at.
	maxScopeTokens = 32
)

// jobExecScope is the scope a session needs to run commands in running CI
// jobs. The Platform API checks for it on the session; this server only
// records what was granted.
const jobExecScope = "buildpulse.jobs.exec"

// jobExecSwitch is the operator's switch for run_in_job and its scope.
const jobExecSwitch = "MCP_JOB_EXEC_TOOL"

// jobExecOn reads the switch. Only "on" turns it on: a typo must not.
func jobExecOn(getenv func(string) string) bool {
	return strings.EqualFold(strings.TrimSpace(getenv(jobExecSwitch)), "on")
}

// supportedScopes are the scopes /oauth/authorize can grant, in the order
// they are reported, with run_in_job off.
var supportedScopes = []string{defaultScope}

// supportedScopesWithJobExec are the scopes with run_in_job on.
var supportedScopesWithJobExec = []string{defaultScope, jobExecScope}

// scopes are the scopes this server grants right now.
func (s *oauthServer) scopes() []string {
	if s.jobExec {
		return supportedScopesWithJobExec
	}
	return supportedScopes
}

var errInvalidScope = errors.New("scope must be space-separated scope names in printable ASCII")

// normalizeScope returns the scopes to record for a requested scope string:
// the supported ones, each once, in a fixed order, or the default scope when
// none was asked for. dropped lists the well-formed values that were ignored.
func normalizeScope(raw string) (scope string, dropped []string, err error) {
	return normalizeScopeFor(raw, supportedScopes)
}

// normalizeScopeFor is normalizeScope against a given set of supported
// scopes, the first of which is the default every authorization carries.
func normalizeScopeFor(raw string, supported []string) (scope string, dropped []string, err error) {
	if len(raw) > maxScopeLen {
		return "", nil, errInvalidScope
	}
	for i := 0; i < len(raw); i++ {
		// RFC 6749 section 3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E ),
		// separated by single spaces.
		c := raw[i]
		if c == ' ' {
			continue
		}
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return "", nil, errInvalidScope
		}
	}
	tokens := strings.Fields(raw)
	if len(tokens) > maxScopeTokens {
		return "", nil, errInvalidScope
	}
	asked := map[string]bool{}
	for _, tok := range tokens {
		if asked[tok] {
			continue
		}
		asked[tok] = true
		if !contains(supported, tok) {
			dropped = append(dropped, tok)
		}
	}
	// The default scope is on every authorization, asked for or not. Any
	// other scope is granted only when it was asked for.
	granted := make([]string, 0, len(supported))
	granted = append(granted, defaultScope)
	for _, s := range supported {
		if s != defaultScope && asked[s] {
			granted = append(granted, s)
		}
	}
	return strings.Join(granted, " "), dropped, nil
}

// stillGranted is the part of an already granted scope string this server
// grants today. It is used when a token is issued from a stored grant (a
// code or a refresh token): it can only take scopes away, never add one, so
// a session that was approved without a scope does not gain it later, and
// one that had it loses it when the operator turns the switch off.
func (s *oauthServer) stillGranted(granted string) string {
	scope, _, err := normalizeScopeFor(granted, s.scopes())
	if err != nil {
		return defaultScope
	}
	return scope
}

// hasScope reports whether a granted scope string includes name.
func hasScope(granted, name string) bool {
	return contains(strings.Fields(granted), name)
}

// scopeList is a granted scope string as the list stored on a session.
func scopeList(granted string) []string {
	list := strings.Fields(granted)
	if len(list) == 0 {
		return []string{defaultScope}
	}
	return list
}
