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

const (
	// maxScopeLen bounds the scope parameter; the supported set is tiny.
	maxScopeLen = 512
	// maxScopeTokens bounds how many scope values are looked at.
	maxScopeTokens = 32
)

// supportedScopes are the scopes /oauth/authorize can grant, in the order
// they are reported.
var supportedScopes = []string{defaultScope}

var errInvalidScope = errors.New("scope must be space-separated scope names in printable ASCII")

// normalizeScope returns the scopes to record for a requested scope string:
// the supported ones, each once, in a fixed order, or the default scope when
// none was asked for. dropped lists the well-formed values that were ignored.
func normalizeScope(raw string) (scope string, dropped []string, err error) {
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
		if !contains(supportedScopes, tok) {
			dropped = append(dropped, tok)
		}
	}
	granted := make([]string, 0, len(supportedScopes))
	for _, s := range supportedScopes {
		if asked[s] {
			granted = append(granted, s)
		}
	}
	if len(granted) == 0 {
		// Nothing this server knows was asked for (or nothing at all): the
		// one scope every authorization carries.
		granted = append(granted, defaultScope)
	}
	return strings.Join(granted, " "), dropped, nil
}
