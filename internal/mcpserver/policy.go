package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Generous per-token tool-call budget (DEV-189 / SECURITY.md P1).
// Sequential triage (`list_my_organizations` → `list_repositories` →
// `find_flaky_tests` → `get_test_history` × N) is the product workflow.
// We 429-as-a-tool-result when the budget is spent; we never kill the
// session or require HITL on these read tools.
const (
	toolRateLimit  = 120
	toolRateWindow = time.Minute
)

type tokenLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newTokenLimiter() *tokenLimiter {
	return &tokenLimiter{hits: make(map[string][]time.Time)}
}

func (l *tokenLimiter) allow(key string, now time.Time) bool {
	if key == "" {
		key = "anonymous"
	}
	cutoff := now.Add(-toolRateWindow)
	l.mu.Lock()
	defer l.mu.Unlock()

	// Drop keys whose hits have all aged out so a long-lived ECS task
	// does not retain one map entry per token that ever called a tool.
	for k, ts := range l.hits {
		j := 0
		for j < len(ts) && !ts[j].After(cutoff) {
			j++
		}
		ts = ts[j:]
		if len(ts) == 0 {
			delete(l.hits, k)
		} else {
			l.hits[k] = ts
		}
	}

	times := l.hits[key]
	if len(times) >= toolRateLimit {
		return false
	}
	l.hits[key] = append(times, now)
	return true
}

var defaultLimiter = newTokenLimiter()

// auditEntry is one tool call in the audit log.
type auditEntry struct {
	Tool   string
	Org    string
	Status string
	// TokenKey identifies the credential without being it: the first 16 hex
	// characters of its SHA-256, which is also how an API token's stored
	// hash begins.
	TokenKey string
	// Sandbox is the sandbox a sandbox tool acted on.
	Sandbox string
}

// auditf writes the structured tool audit line. Tests may replace it.
//
// The line carries identifiers only. It never carries the credential, a
// preview URL or its token, a command, a file path or file contents, or
// anything a tool returned.
var auditf = func(e auditEntry) {
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	log.Printf("mcp_audit tool=%q org=%q status=%q token_key=%q sandbox=%q",
		e.Tool, dash(e.Org), e.Status, dash(e.TokenKey), dash(e.Sandbox))
}

func (c *Client) tokenKey() string {
	if c == nil || c.token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(c.token))
	return hex.EncodeToString(sum[:8])
}

// organizationIDFrom reads a tool input's organization_id.
func organizationIDFrom(in any) string { return inputField(in, "organization_id") }

// auditID is an id argument as the audit line may carry it: the value when
// it has the shape of an id, "invalid" when the caller sent something else
// (which is never written to the log), "" when it sent nothing.
func auditID(v string, shape *regexp.Regexp) string {
	switch {
	case v == "":
		return ""
	case shape.MatchString(v):
		return v
	}
	return "invalid"
}

// inputField reads one top-level string argument of a tool input by its JSON
// name. It looks at that field only: an input can carry megabytes (a file to
// write), and none of it is copied or encoded to find an id.
func inputField(in any, name string) string {
	v := reflect.ValueOf(in)
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return ""
	}
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Type.Kind() != reflect.String || !f.IsExported() {
			continue
		}
		if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag == name {
			return v.Field(i).String()
		}
	}
	return ""
}

// rateLimitedResult is returned as a plain error so the SDK emits an IsError
// result carrying only this text. A hand-built CallToolResult with a zero Out
// would also get the zero struct attached as structuredContent (see
// overageAware), which some clients render as data.
func rateLimitedResult[Out any]() (*mcp.CallToolResult, Out, error) {
	var zero Out
	return nil, zero, errors.New("" +
		"This BuildPulse token has hit the per-minute tool-call limit " +
		fmt.Sprintf("(%d calls / %s). ", toolRateLimit, toolRateWindow) +
		"Wait a few seconds and retry. The session is still valid; nothing was revoked.")
}

// guarded applies per-token rate limits and the tool audit log, then
// overageAware. Rate-limit refusals are tool results (retryable), not
// transport errors and not session kills.
func guarded[In, Out any](c *Client, tool string, h mcp.ToolHandlerFor[In, Out]) mcp.ToolHandlerFor[In, Out] {
	inner := overageAware(h)
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		entry := auditEntry{Tool: tool, TokenKey: c.tokenKey(),
			Org:     auditID(organizationIDFrom(in), uuidRe),
			Sandbox: auditID(inputField(in, "sandbox_id"), sandboxIDRe)}
		if !defaultLimiter.allow(c.tokenKey(), time.Now()) {
			entry.Status = "rate_limited"
			auditf(entry)
			return rateLimitedResult[Out]()
		}
		res, out, err := inner(ctx, req, in)
		entry.Status = "ok"
		switch {
		case err != nil:
			entry.Status = "error"
		case res != nil && res.IsError:
			entry.Status = "error"
		}
		if sandboxTools[tool] {
			c.completeSandboxAudit(ctx, &entry, out)
		}
		auditf(entry)
		return res, out, err
	}
}
