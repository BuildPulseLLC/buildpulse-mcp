package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A create_sandbox call that is sent twice must make one sandbox.
//
// The sandbox API takes an Idempotency-Key on create and answers a repeat of
// the same key with the first answer. A key that is random per call does not
// help the case that matters here: the client (or something between it and
// this server) sends the same tools/call again because the first answer was
// slow or lost. So the key is derived from what identifies the call:
//
//	the credential, the client's session id, the JSON-RPC request id, the
//	create arguments, and a ten-minute window.
//
// The session id is what tells two clients apart. Many agents can share one
// API token, each counts its request ids from the start, and a create with
// default arguments looks the same from all of them: without the session id
// they would be handed each other's sandbox. The server gives every session
// its own id at initialize and a client sends it back on each request, so a
// repeat carries the same one and another client never does.
//
// The arguments are part of the key so that a different create is never
// mistaken for a repeat, and the window bounds how long a request id is
// remembered: the API keeps a key for a day, a retry arrives within seconds.
//
// A call with no session id or no request id (the stdio server, a client
// that sends no session header) gets a random key, as before: such a call is
// not protected against a repeat, and can never be answered with a sandbox
// that belongs to another call.

const (
	// RequestIDHeader carries the JSON-RPC request id of the tools/call from
	// the hosted transport to the tool handler. The hosted server sets it on
	// the inbound request after dropping any value the client sent; the SDK
	// hands the request's headers to the handler.
	RequestIDHeader = "X-Buildpulse-Mcp-Request-Id"
	// sessionIDHeader is the MCP Streamable HTTP session header.
	sessionIDHeader = "Mcp-Session-Id"

	createKeyWindow = 10 * time.Minute
)

type idempotencyKeyCtx struct{}

func withIdempotencyKey(ctx context.Context, key string) context.Context {
	if key == "" {
		return ctx
	}
	return context.WithValue(ctx, idempotencyKeyCtx{}, key)
}

func idempotencyKeyFrom(ctx context.Context) string {
	key, _ := ctx.Value(idempotencyKeyCtx{}).(string)
	return key
}

// createSandboxKey derives the Idempotency-Key for one create_sandbox call,
// or "" when the call cannot be told apart from another client's (no session
// id) or from another call (no request id).
func createSandboxKey(c *Client, req *mcp.CallToolRequest, body map[string]any, now time.Time) string {
	return toolCallKey("create_sandbox", c, req, body, now)
}

// toolCallKey is createSandboxKey for any tool that makes sandboxes
// (fork_sandbox too): the tool's name is part of the key.
func toolCallKey(tool string, c *Client, req *mcp.CallToolRequest, body map[string]any, now time.Time) string {
	if c == nil || req == nil || req.Extra == nil || req.Extra.Header == nil {
		return ""
	}
	rpcID := strings.TrimSpace(req.Extra.Header.Get(RequestIDHeader))
	session := strings.TrimSpace(req.Extra.Header.Get(sessionIDHeader))
	if rpcID == "" || session == "" {
		return ""
	}
	args, err := json.Marshal(body) // map keys are written sorted
	if err != nil {
		return ""
	}
	token := sha256.Sum256([]byte(c.token))
	h := sha256.New()
	for _, part := range [][]byte{
		[]byte(tool),
		token[:],
		[]byte(session),
		[]byte(rpcID),
		[]byte(strconv.FormatInt(now.Unix()/int64(createKeyWindow/time.Second), 10)),
		args,
	} {
		// Length-prefixed, so no two different sets of parts hash alike.
		h.Write([]byte(strconv.Itoa(len(part))))
		h.Write([]byte{':'})
		h.Write(part)
	}
	return "mcp-" + hex.EncodeToString(h.Sum(nil))[:40]
}

// createInProgressRetry is how long a repeat waits before asking again
// (the API's own Retry-After); a var so a test need not wait it out.
var createInProgressRetry = 2 * time.Second

// createInProgressWait is how long a repeat waits for the first send of the
// same create to finish: a little longer than the create itself waits.
const createInProgressWait = 40 * time.Second

// createSandboxOnce sends the create. When the API answers that a create
// with the same key is still running (this call is a repeat and the first
// send has not finished), it asks again until the first one's answer is
// there, so the repeat returns the same sandbox.
func createSandboxOnce(ctx context.Context, c *Client, body map[string]any, out *platformSandbox) error {
	deadline := time.Now().Add(createInProgressWait)
	for {
		_, err := c.sandboxCall(ctx, http.MethodPost, "/api/v1/sandboxes", nil, body, out)
		var se *SandboxError
		if err == nil || !errors.As(err, &se) || se.Reason != "idempotency_in_progress" || !time.Now().Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(createInProgressRetry):
		}
	}
}
