package mcpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Agent sandbox tools: create a private Linux microVM in a region, run
// commands in it, move files, pause, resume and delete it, snapshot it and
// start new sandboxes from the snapshot, and open a preview URL to one of its
// ports, through platform-api's /api/v1/sandboxes and /api/v1/snapshots (a
// bp_ token with the sandbox:write scope).
//
// They are listed only for a token whose organization can use sandboxes:
// NewWithOptions asks platform-api for a quote once per token (cached), and
// lists the tools only on a 200. A tool that is not listed is not registered,
// so calling it is refused as unknown. OAuth sessions (chat connectors) are
// asked about only when Options.SandboxToolsForOAuthSessions is set, and
// platform-api answers 200 only for a session that holds the sandbox grant:
// its user chose "Allow sandboxes, charged to <organization>" on the hosted
// server's consent screen (cmd/mcp-remote/sandbox_grant.go), which fixes the
// organization every sandbox call acts on and charges. Options.SandboxToolsOff
// turns the tools off for everyone, and nothing about sandboxes is in the
// server instructions, so the surface stays dark for everyone else.
//
// The tools that start or restart billing say so in their title, which is
// what a client shows when it asks the user to approve a call, and in the
// first words of their description.
//
// A chat must not leave a machine billing: every sandbox created here gets a
// lifetime (timeout_minutes, default 60) and a hard spend cap (max_cost_usd,
// default $0.25), and an idle sandbox pauses itself after 15 minutes.

const (
	sandboxDefaultTimeoutMinutes = 60
	sandboxMaxTimeoutMinutes     = 24 * 60
	sandboxDefaultMaxCostUSD     = 0.25
	// sandboxMinMaxCostUSD is the API's own floor for a spend cap.
	sandboxMinMaxCostUSD = 0.01
	sandboxMaxMaxCostUSD = 25.0
	// sandboxCommandWait is how long one tool call waits for a command; a
	// longer one comes back running, with a command_id for
	// get_command_result. Under the shared ALB's 300 s idle timeout.
	sandboxCommandWait = 120
	// sandboxMaxReadBytes is the most read_file returns to the model.
	sandboxMaxReadBytes = 1 << 20
	// sandboxMaxWriteBytes is the most write_file accepts from the model.
	sandboxMaxWriteBytes = 10 << 20
	sandboxVisibleTTL    = 5 * time.Minute
	sandboxHiddenTTL     = time.Minute
	// sandboxAPIWait is the longest wait the API takes on a create, a
	// snapshot or a snapshot read (waitSeconds, timeout).
	sandboxAPIWait = 45
	// sandboxVisibilityMaxEntries bounds the visibility cache.
	sandboxVisibilityMaxEntries = 10000
	// Snapshot and preview URL lifetimes the API accepts.
	snapshotMaxTTLHours  = 90 * 24
	previewMaxTTLMinutes = 7 * 24 * 60
)

// --- visibility -----------------------------------------------------------------

type visibility struct {
	ok      bool
	expires time.Time
}

// sandboxVisibility caches the probe per token: sha256(token) -> visibility.
var sandboxVisibility = struct {
	sync.Mutex
	m map[string]visibility
}{m: map[string]visibility{}}

func sandboxVisibilityGet(key string, now time.Time) (bool, bool) {
	sandboxVisibility.Lock()
	defer sandboxVisibility.Unlock()
	v, ok := sandboxVisibility.m[key]
	if !ok || !now.Before(v.expires) {
		return false, false
	}
	return v.ok, true
}

// sandboxVisibilityWasVisible reports whether the last answer kept for key,
// expired or not, was a visible one.
func sandboxVisibilityWasVisible(key string) bool {
	sandboxVisibility.Lock()
	defer sandboxVisibility.Unlock()
	return sandboxVisibility.m[key].ok
}

func sandboxVisibilityPut(key string, v visibility, now time.Time) {
	sandboxVisibility.Lock()
	defer sandboxVisibility.Unlock()
	if len(sandboxVisibility.m) >= sandboxVisibilityMaxEntries {
		for k, old := range sandboxVisibility.m {
			if !now.Before(old.expires) {
				delete(sandboxVisibility.m, k)
			}
		}
		// Still full of live answers: start over rather than grow. The
		// next request for each token asks again.
		if len(sandboxVisibility.m) >= sandboxVisibilityMaxEntries {
			sandboxVisibility.m = map[string]visibility{}
		}
	}
	sandboxVisibility.m[key] = v
}

// SandboxesVisible reports whether this session may see the agent sandbox
// tools: never with Options.SandboxToolsOff, only bp_ tokens unless
// Options.SandboxToolsForOAuthSessions, and only when platform-api answers
// the quote for the token (its organization has sandboxes and the token has
// the sandbox:write scope). Cached per token; any failure hides the tools
// (fails closed).
func (c *Client) SandboxesVisible(ctx context.Context, opts Options) bool {
	if opts.SandboxToolsOff || c == nil || c.token == "" {
		return false
	}
	if !strings.HasPrefix(c.token, "bp_") && !opts.SandboxToolsForOAuthSessions {
		return false
	}
	// A bp_ string that is not shaped like an API token is refused by the
	// Platform API without a lookup: nothing to ask (authcache.go).
	if !apiTokenShaped(c.token) {
		return false
	}
	sum := sha256.Sum256([]byte(c.token))
	key := hex.EncodeToString(sum[:])
	if ok, hit := sandboxVisibilityGet(key, time.Now()); hit {
		return ok
	}
	// A token never seen working is only asked about while its caller is
	// within its budget of refused probes; one that was visible before is
	// always asked again.
	gate := opts.SandboxProbeGate
	if gate != nil && !sandboxVisibilityWasVisible(key) && !gate.Allow() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var q struct {
		CostPerMinuteUSD float64 `json:"costPerMinuteUsd"`
	}
	status, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/sandboxes/quote", nil, nil, &q)
	if gate != nil && status == http.StatusUnauthorized {
		gate.Refused()
	}
	ok := err == nil && status == http.StatusOK && q.CostPerMinuteUSD > 0
	ttl := sandboxHiddenTTL
	if ok {
		ttl = sandboxVisibleTTL
	}
	now := time.Now()
	sandboxVisibilityPut(key, visibility{ok: ok, expires: now.Add(ttl)}, now)
	return ok
}

// --- transport ----------------------------------------------------------------------

// sandboxHTTP outlives the 30 s client: a command may run for minutes.
var sandboxHTTP = &http.Client{Timeout: (sandboxCommandWait + 60) * time.Second, CheckRedirect: sameHostRedirect}

// SandboxError is the sandbox API's error body, kept typed so a tool can say
// what to do next (a spend cap, a paused sandbox).
type SandboxError struct {
	Status int
	Msg    string `json:"error"`
	Reason string `json:"reason"`
}

func (e *SandboxError) Error() string {
	switch {
	case e.Status == http.StatusForbidden && strings.HasPrefix(e.Reason, "scope_required"):
		return "This BuildPulse API token cannot manage sandboxes. Create a token with the sandbox:write scope " +
			"(Organization Settings, API Tokens) and use it for this MCP server."
	case e.Status == http.StatusNotFound && e.Msg == "not found":
		return "Agent sandboxes are not available to this organization."
	}
	// What the platform says about the organization's account before it
	// starts anything. Each one is something a person fixes in BuildPulse,
	// not something to retry.
	switch e.Reason {
	case "card_required":
		return "Sandboxes are billed to a payment card, and this organization has none on file. " +
			"An owner or admin adds one in BuildPulse (https://buildpulse.io, the organization's Runners page); then try again. Nothing was started and nothing was charged."
	case "card_not_proven":
		return "This organization's payment card has not completed its first charge yet, so sandboxes are not on. " +
			"It usually goes through within a minute of adding the card; if it does not, an owner or admin checks the card in BuildPulse (https://buildpulse.io). Nothing was started and nothing was charged."
	case "billing_hold":
		return "This organization's last BuildPulse payment did not go through, so new sandboxes are on hold. " +
			"An owner or admin updates the payment card in BuildPulse (https://buildpulse.io); then try again. Nothing was started."
	case "beta_approval_required":
		return "This organization has not been given access to agent sandboxes yet. An owner or admin can request it on the organization's Sandboxes page in BuildPulse. Nothing was started."
	case "runner_tenant_not_ready", "no_runner_tenant":
		return "This organization has not finished setting up BuildPulse billing, which sandboxes use. " +
			"An owner or admin opens the organization's Runners page in BuildPulse (https://buildpulse.io) and adds a payment card; then try again. Nothing was started."
	case "session_organization_fixed":
		return "This connection can use sandboxes only in the organization chosen when it was authorized. To use another organization, disconnect and connect BuildPulse again and choose it."
	case "session_cannot_set_limits":
		return "A chat connection cannot change the organization's monthly sandbox cap. An owner or admin sets it in BuildPulse."
	case "session_max_cost_out_of_range":
		return fmt.Sprintf("max_cost_usd must be %g to %g for a sandbox started from this connection.", sandboxMinMaxCostUSD, sandboxMaxMaxCostUSD)
	}
	msg := fmt.Sprintf("sandbox API %d: %s", e.Status, e.Msg)
	if e.Reason != "" {
		msg += " (" + e.Reason + ")"
	}
	switch e.Reason {
	case "cost_cap_reached":
		return msg + ". The sandbox reached its spend cap and was paused with its files kept; resume_sandbox with a higher max_cost_usd to continue."
	case "monthly_cap_reached":
		return msg + ". The organization reached its monthly sandbox spend cap; an admin can raise it."
	case "unknown_size":
		return msg + ". size is one of " + strings.Join(sandboxSizeNames(), ", ") + "."
	case "size_unavailable_in_region":
		return msg + ". This region does not offer that size; call list_sandbox_sizes with the region for the sizes it has, or pick another region."
	case "background_not_supported_restart_sandbox":
		return msg + ". This sandbox runs an older guest agent that cannot run background commands; restart_sandbox (files are kept, running processes are not) and try again."
	case "bad_signal":
		return msg + ". signal is one of " + strings.Join(sandboxSignals, ", ") + "."
	case "paused":
		return msg + ". The sandbox is paused; resume_sandbox first."
	case "unknown_region", "region_unavailable":
		return msg + ". Call list_sandbox_regions for the regions a sandbox can run in."
	case "snapshot_in_other_region":
		return msg + ". A sandbox started from a snapshot runs in the snapshot's region; leave region out."
	case "snapshot_not_ready", "snapshot_in_progress":
		return msg + ". A snapshot is still being written; call get_snapshot (it waits until the snapshot is ready) and retry."
	case "snapshot_storage_limit":
		return msg + ". The organization's snapshot limits are reached; list_snapshots shows them, delete_snapshot frees room."
	case "too_many_urls":
		return msg + ". The sandbox has the most live preview URLs it may have; revoke one with revoke_preview_url."
	case "deleted", "deleting":
		return msg + ". The sandbox was deleted; it cannot be resumed. Create a new one with create_sandbox."
	case "failed":
		return msg + ". The sandbox failed (it could not start or was lost); create a new one with create_sandbox."
	case "command_not_found":
		return msg + ". No command with that id in this sandbox; use the id run_command returned."
	case "pausing":
		return msg + ". The sandbox is pausing; resume_sandbox queues a resume that runs when the pause is done."
	case "preview_unavailable":
		return msg + ". Preview URLs are not available in this sandbox's region yet."
	case "idempotency_in_progress":
		return msg + ". The first send of this create is still running; call list_sandboxes in a few seconds to find the sandbox it made instead of creating another."
	case "network_unknown_egress", "network_too_many_allow_entries", "network_bad_allow_entry":
		return msg + ". network is full, none or allowlist; allowed_hosts takes up to 64 host names, *.domains, IPv4 addresses or CIDR ranges."
	}
	switch e.Status {
	case http.StatusConflict:
		msg += ". Check the sandbox state with list_sandboxes: a paused sandbox needs resume_sandbox first."
	case http.StatusTooManyRequests:
		msg += ". A limit was reached; wait a few seconds and retry, or delete what is no longer needed."
	case http.StatusServiceUnavailable:
		msg += ". No capacity right now; retry in a few seconds."
	}
	return msg
}

// sandboxCall makes one sandbox API call. jsonIn or rawIn is the body; out,
// when non-nil, receives the JSON answer; rawOut, when non-nil, the raw bytes.
func (c *Client) sandboxCall(ctx context.Context, method, path string, params url.Values, jsonIn any, out any,
	rawOut ...*[]byte) (int, error) {
	full, err := c.resolveAPIURL(path, params)
	if err != nil {
		return 0, err
	}
	// A token the Platform API keeps refusing is answered here (authcache.go).
	if c.authRejected() {
		return http.StatusUnauthorized, &SandboxError{Status: http.StatusUnauthorized, Msg: "the token is missing, invalid or expired"}
	}
	var body io.Reader
	var ctype string
	if raw, ok := jsonIn.([]byte); ok {
		body, ctype = bytes.NewReader(raw), "application/octet-stream"
	} else if jsonIn != nil {
		b, err := json.Marshal(jsonIn)
		if err != nil {
			return 0, err
		}
		body, ctype = bytes.NewReader(b), "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, full, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent())
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if method == http.MethodPost && (path == "/api/v1/sandboxes" || strings.HasSuffix(path, "/fork")) {
		// The key a retry of the same call repeats when the handler could
		// derive one (tools_sandboxes_idem.go); a fresh one otherwise.
		key := idempotencyKeyFrom(ctx)
		if key == "" {
			key = randomKey()
		}
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := sandboxHTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("sandbox API request failed: %w", err)
	}
	defer resp.Body.Close()
	c.noteAuth(resp.StatusCode)
	b, err := io.ReadAll(io.LimitReader(resp.Body, sandboxMaxReadBytes+1))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		se := &SandboxError{Status: resp.StatusCode}
		if json.Unmarshal(bytes.TrimSpace(b), se) != nil || se.Msg == "" {
			se.Msg = strings.TrimSpace(truncate(b, 200))
		}
		if resp.StatusCode == http.StatusUnauthorized {
			se.Msg = "the token is missing, invalid or expired"
		}
		return resp.StatusCode, se
	}
	if len(rawOut) > 0 && rawOut[0] != nil {
		*rawOut[0] = b
		return resp.StatusCode, nil
	}
	if out != nil {
		// A long command is kept alive with leading newlines.
		if err := json.Unmarshal(bytes.TrimSpace(b), out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode JSON: %w", err)
		}
	}
	return resp.StatusCode, nil
}

func randomKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// --- wire shapes ------------------------------------------------------------------------

type platformSandbox struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	State            string            `json:"state"`
	Size             string            `json:"size"`
	Region           string            `json:"region"`
	CreatedAt        string            `json:"createdAt"`
	CostUSD          float64           `json:"costUsd"`
	CostPerMinuteUSD float64           `json:"costPerMinuteUsd"`
	MaxCostUSD       float64           `json:"maxCostUsd"`
	PauseReason      string            `json:"pauseReason"`
	TimeoutSeconds   int               `json:"timeoutSeconds"`
	Metadata         map[string]string `json:"metadata"`
	Failure          string            `json:"failure"`
	Network          *struct {
		Egress string   `json:"egress"`
		Allow  []string `json:"allow"`
	} `json:"network"`
}

type sandboxOut struct {
	ID               string   `json:"id"`
	Name             string   `json:"name,omitempty"`
	State            string   `json:"state" jsonschema:"starting, ready, pausing, paused, resuming, deleting, deleted or failed"`
	Size             string   `json:"size,omitempty"`
	Region           string   `json:"region,omitempty"`
	CreatedAt        string   `json:"created_at,omitempty"`
	CostUSD          float64  `json:"cost_usd" jsonschema:"what the sandbox has cost so far"`
	CostPerMinuteUSD float64  `json:"cost_per_minute_usd,omitempty"`
	MaxCostUSD       float64  `json:"max_cost_usd,omitempty" jsonschema:"the sandbox's spend cap"`
	PauseReason      string   `json:"pause_reason,omitempty" jsonschema:"why a paused sandbox was paused: api, idle, max_run, cost_cap or monthly_cap"`
	TimeoutSeconds   int      `json:"timeout_seconds,omitempty" jsonschema:"the sandbox is deleted this long after create"`
	Failure          string   `json:"failure,omitempty"`
	Network          string   `json:"network,omitempty" jsonschema:"the sandbox's outbound network policy: full, none or allowlist"`
	AllowedHosts     []string `json:"allowed_hosts,omitempty" jsonschema:"with network allowlist: what the sandbox may reach"`
}

func toSandboxOut(p platformSandbox) sandboxOut {
	out := sandboxOut{ID: p.ID, Name: p.Name, State: p.State, Size: p.Size, Region: p.Region, CreatedAt: p.CreatedAt,
		CostUSD: p.CostUSD, CostPerMinuteUSD: p.CostPerMinuteUSD, MaxCostUSD: p.MaxCostUSD, PauseReason: p.PauseReason,
		TimeoutSeconds: p.TimeoutSeconds, Failure: p.Failure}
	// The policy as the API reports it, never as it was asked for.
	if p.Network != nil {
		out.Network, out.AllowedHosts = p.Network.Egress, p.Network.Allow
	}
	return out
}

type platformCommand struct {
	ID              int64  `json:"id"`
	State           string `json:"state"`
	ExitCode        *int   `json:"exitCode"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdoutTruncated"`
	StderrTruncated bool   `json:"stderrTruncated"`
	Bytes           int64  `json:"bytes"`
	Error           string `json:"error"`
	DurationMs      int64  `json:"durationMs"`
	Background      bool   `json:"background"`
	PID             int    `json:"pid"`
	Signal          string `json:"signal"`
	Command         string `json:"command"`
	CreatedAt       string `json:"createdAt"`
}

type commandOut struct {
	CommandID       int64  `json:"command_id"`
	State           string `json:"state" jsonschema:"done, failed (could not run), or running (call get_command_result, or get_command_output for a background command)"`
	ExitCode        *int   `json:"exit_code,omitempty"`
	Stdout          string `json:"stdout,omitempty"`
	Stderr          string `json:"stderr,omitempty"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty" jsonschema:"stdout is capped at 128 KB"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	DurationMs      int64  `json:"duration_ms,omitempty"`
	Error           string `json:"error,omitempty"`
	Background      bool   `json:"background,omitempty" jsonschema:"started with background: true"`
	PID             int    `json:"pid,omitempty" jsonschema:"the process id inside the sandbox, once started"`
	Signal          string `json:"signal,omitempty" jsonschema:"set when the command ended because it was killed (TERM, KILL and so on)"`
	Command         string `json:"command,omitempty"`
	CreatedAt       string `json:"created_at,omitempty"`
}

func toCommandOut(c platformCommand) commandOut {
	state := c.State
	if state != "done" && state != "failed" {
		state = "running"
	}
	return commandOut{CommandID: c.ID, State: state, ExitCode: c.ExitCode, Stdout: c.Stdout, Stderr: c.Stderr,
		StdoutTruncated: c.StdoutTruncated, StderrTruncated: c.StderrTruncated, DurationMs: c.DurationMs, Error: c.Error,
		Background: c.Background, PID: c.PID, Signal: c.Signal, Command: c.Command, CreatedAt: c.CreatedAt}
}

var (
	sandboxIDRe     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	sandboxRegionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	// previewURLIDRe: a preview URL id is 16 lowercase letters and digits,
	// or "public" for a port's public URL.
	previewURLIDRe = regexp.MustCompile(`^(?:[a-z0-9]{16}|public)$`)
)

func validSandboxID(id string) error {
	if !sandboxIDRe.MatchString(id) {
		return errors.New("sandbox_id must be a sandbox id from create_sandbox or list_sandboxes")
	}
	return nil
}

func validSnapshotID(id string) error {
	if !sandboxIDRe.MatchString(id) {
		return errors.New("snapshot_id must be a snapshot id from create_snapshot or list_snapshots")
	}
	return nil
}

func validPort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("port must be 1 to 65535")
	}
	return nil
}

func validMaxCost(v float64) error {
	if v < sandboxMinMaxCostUSD || v > sandboxMaxMaxCostUSD {
		return fmt.Errorf("max_cost_usd must be %g to %g", sandboxMinMaxCostUSD, sandboxMaxMaxCostUSD)
	}
	return nil
}

// --- snapshot and preview URL wire shapes -----------------------------------------------

type platformSnapshot struct {
	ID              string `json:"id"`
	Region          string `json:"region"`
	Name            string `json:"name"`
	State           string `json:"state"`
	SourceSandboxID string `json:"sourceSandboxId"`
	Size            string `json:"size"`
	Memory          *bool  `json:"memory"`
	Bytes           int64  `json:"bytes"`
	CreatedAt       string `json:"createdAt"`
	ReadyAt         string `json:"readyAt"`
	ExpiresAt       string `json:"expiresAt"`
	SourcePausedMs  int64  `json:"sourcePausedMs"`
	Failure         string `json:"failure"`
}

type snapshotOut struct {
	ID              string `json:"id"`
	Name            string `json:"name,omitempty"`
	State           string `json:"state" jsonschema:"creating, ready, failed or deleted"`
	Region          string `json:"region,omitempty" jsonschema:"where the snapshot is kept; sandboxes started from it run there"`
	SourceSandboxID string `json:"source_sandbox_id,omitempty"`
	Size            string `json:"size,omitempty"`
	Memory          bool   `json:"memory" jsonschema:"true: disk and memory (processes resume). false: filesystem only (sandboxes boot fresh from its disk)"`
	Bytes           int64  `json:"bytes" jsonschema:"stored size; 0 until ready"`
	CreatedAt       string `json:"created_at,omitempty"`
	ReadyAt         string `json:"ready_at,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty" jsonschema:"when the snapshot is deleted"`
	SourcePausedMs  int64  `json:"source_paused_ms,omitempty" jsonschema:"how long the source sandbox was frozen"`
	Failure         string `json:"failure,omitempty"`
}

func toSnapshotOut(p platformSnapshot) snapshotOut {
	// An answer without the field is a disk and memory snapshot (the API's default).
	memory := p.Memory == nil || *p.Memory
	return snapshotOut{ID: p.ID, Name: p.Name, State: p.State, Region: p.Region, SourceSandboxID: p.SourceSandboxID, Size: p.Size,
		Memory: memory, Bytes: p.Bytes, CreatedAt: p.CreatedAt, ReadyAt: p.ReadyAt, ExpiresAt: p.ExpiresAt,
		SourcePausedMs: p.SourcePausedMs, Failure: p.Failure}
}

type platformPreviewURL struct {
	ID        string `json:"id"`
	SandboxID string `json:"sandboxId"`
	Port      int    `json:"port"`
	Public    bool   `json:"public"`
	URL       string `json:"url"`
	Host      string `json:"host"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
	CreatedAt string `json:"createdAt"`
}

type previewURLOut struct {
	ID        string `json:"id" jsonschema:"the URL's id (public for the port's public URL); revoke_preview_url takes it as url_id"`
	SandboxID string `json:"sandbox_id,omitempty"`
	Port      int    `json:"port"`
	Public    bool   `json:"public"`
	URL       string `json:"url,omitempty" jsonschema:"the URL to open; a signed URL carries its token and is only returned when it is created"`
	Host      string `json:"host,omitempty"`
	Token     string `json:"token,omitempty" jsonschema:"for a signed URL, only when it is created; a program can send it as the X-BP-Preview-Token header"`
	ExpiresAt string `json:"expires_at,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	Notice    string `json:"notice,omitempty" jsonschema:"set on a public URL: who can reach the port; tell the user"`
}

func toPreviewURLOut(p platformPreviewURL) previewURLOut {
	return previewURLOut{ID: p.ID, SandboxID: p.SandboxID, Port: p.Port, Public: p.Public, URL: p.URL, Host: p.Host,
		Token: p.Token, ExpiresAt: p.ExpiresAt, CreatedAt: p.CreatedAt}
}

// --- registration -----------------------------------------------------------------------------

func boolp(v bool) *bool { return &v }

// SandboxBillingMetaKey is the `_meta` key on the sandbox tools that change
// what the organization is being billed for: "starts" (create_sandbox),
// "restarts" (resume_sandbox) or "stops" (pause_sandbox, delete_sandbox).
// MCP has no cost annotation, so a client that wants to treat spending calls
// differently can read this; the same fact is in each tool's title and
// description for every client that does not.
const SandboxBillingMetaKey = "io.buildpulse/billing"

func registerSandboxTools(s *mcp.Server, c *Client) {
	add := func(name, title, desc string, readOnly, destructive, openWorld bool) *mcp.Tool {
		return withSandboxNotes(&mcp.Tool{Name: name, Title: title, Description: desc, Annotations: &mcp.ToolAnnotations{
			Title: title, ReadOnlyHint: readOnly, DestructiveHint: boolp(destructive), OpenWorldHint: boolp(openWorld),
		}})
	}
	// billed marks a tool that changes billing (SandboxBillingMetaKey).
	billed := func(t *mcp.Tool, effect string) *mcp.Tool {
		t.Meta = mcp.Meta{SandboxBillingMetaKey: effect}
		return t
	}
	createTool := billed(add("create_sandbox", "Create an agent sandbox (costs money)",
		"Costs money: this rents a machine, billed per second to the organization's payment card for as long as it runs (the rate is cost_per_minute_usd in the answer). Create one when the user asked for code to be run or agreed to it, not to look something up. "+
			"Creates a BuildPulse agent sandbox: a private Linux microVM with the BuildPulse CI runner image (git, Node, Python, compilers), usually ready within seconds. "+
			"`size` picks the machine, at "+sandboxVCPUPrice()+": "+sandboxSizePriceList()+". Each size has 2 GiB of memory per vCPU and a 20 GiB disk; the default is "+sandboxDefaultSize+". Pick a larger size only when the work needs it (a big build, parallel tests). "+
			"Every sandbox created here has a lifetime (timeout_minutes, default 60, at most 1440) and a hard spend cap (max_cost_usd, default 0.25, at most 25): it is paused before it would cost more. Raise either only when the user asks. "+
			sandboxCapNote()+

			"Idle for 15 minutes it pauses itself. `region` picks where it runs (list_sandbox_regions; default the organization's default region). "+
			"`snapshot_id` starts it from a snapshot instead of a fresh image, in the snapshot's region: with the files, installed packages and, for a snapshot taken with memory, the running processes. "+
			"Delete it with delete_sandbox when the work is done, so billing stops. Returns the sandbox `id` for run_command, write_file and read_file.",
		false, false, true), "starts")
	createTool.InputSchema = createSandboxSchema()
	mcp.AddTool(s, createTool, guarded(c, "create_sandbox", createSandbox(c)))
	// run_command and write_file change or remove files inside the sandbox
	// (a command can delete anything there, a write replaces a file), so they
	// declare destructiveHint. The blast radius is the sandbox, which the
	// descriptions say.
	mcp.AddTool(s, add("run_command", "Run a command in a sandbox",
		"Run a shell command in a sandbox with `bash -lc` and return its exit code, stdout and stderr (each capped at 128 KB). A non-zero exit code is a result, not an error. "+
			"timeout_seconds (default 300, at most 600) kills the command. This call waits up to 120 seconds; a command still running comes back with state `running` and a `command_id` for get_command_result. "+
			"`background` true starts the command and returns its `command_id` at once, without waiting: use it for a dev server, a watcher or a long build. "+
			"A background command has no time limit unless timeout_seconds is set (at most 86400), and runs until it exits, is stopped with kill_command, or the sandbox is paused or deleted. "+
			"Read its output as it runs with get_command_output, see what is running with list_processes. A background command on its own does not keep the sandbox from pausing when idle. "+
			"The command can change or delete anything inside the sandbox and nothing outside it. The sandbox has internet access; it is a rented machine, not the user's computer.",
		false, true, true), guarded(c, "run_command", runCommand(c)))
	mcp.AddTool(s, add("get_command_result", "Get a sandbox command's result",
		"Wait for (up to 120 seconds) and return a command that run_command answered as `running`: exit code, stdout and stderr once it is done.",
		true, false, false), guarded(c, "get_command_result", getCommandResult(c)))
	mcp.AddTool(s, add("write_file", "Write a file into a sandbox",
		"Write a file at an absolute path in a sandbox (parent directories are created), replacing it if it exists. `content` is text, or base64 with encoding=base64 for binary data. Up to 10 MB.",
		false, true, false), guarded(c, "write_file", writeFile(c)))
	mcp.AddTool(s, add("read_file", "Read a file from a sandbox",
		"Read a file at an absolute path in a sandbox. Text comes back as text; binary data as base64 (encoding=base64). At most 1 MB is returned (`truncated` says when there was more).",
		true, false, false), guarded(c, "read_file", readFile(c)))
	mcp.AddTool(s, add("list_sandboxes", "List agent sandboxes",
		"List the organization's sandboxes that are not deleted, in every region: id, name, state, region, cost so far, spend cap and why a paused one was paused. Use it to find sandboxes to reuse or to clean up.",
		true, false, false), guarded(c, "list_sandboxes", listSandboxes(c)))
	mcp.AddTool(s, billed(add("pause_sandbox", "Pause a sandbox",
		"Pause a sandbox: its memory and disk are kept and billing stops. Running processes continue from where they were on resume_sandbox.",
		false, false, false), "stops"), guarded(c, "pause_sandbox", pauseSandbox(c)))
	mcp.AddTool(s, billed(add("resume_sandbox", "Resume a paused sandbox (billing restarts)",
		"Costs money: a resumed sandbox is billed per second again until it is paused or deleted. "+
			"Resumes a paused sandbox. A sandbox its spend cap paused (pause_reason cost_cap) needs a higher max_cost_usd (at most 25) to resume: raise it only when the user agrees to spend more.",
		false, false, false), "restarts"), guarded(c, "resume_sandbox", resumeSandbox(c)))
	mcp.AddTool(s, billed(add("delete_sandbox", "Delete a sandbox",
		"Delete a sandbox, its memory and its disk. Billing stops. This cannot be undone: files in the sandbox are gone. Snapshots taken from it are kept.",
		false, true, false), "stops"), guarded(c, "delete_sandbox", deleteSandbox(c)))
	mcp.AddTool(s, add("list_sandbox_regions", "List sandbox regions",
		"List the regions a sandbox can run in (`available` true) and which one is the organization's default, for the `region` argument of create_sandbox. Regions that are not available yet are listed too.",
		true, false, false), guarded(c, "list_sandbox_regions", listSandboxRegions(c)))
	mcp.AddTool(s, add("create_snapshot", "Snapshot a sandbox",
		"Take a snapshot of a ready or paused sandbox that new sandboxes can start from (create_sandbox with snapshot_id). Typical use: install dependencies once, snapshot, start every later sandbox from the snapshot. "+
			"`memory` true (the default) captures disk and memory, so running processes resume in sandboxes started from it; the source sandbox is frozen for about 30 seconds while it is written. "+
			"`memory` false captures the disk only: files and installed packages are kept, sandboxes boot fresh from it, and the source is frozen for about a second. "+
			"This call waits up to 45 seconds; a snapshot still in state `creating` is finished with get_snapshot. Snapshots expire (ttl_hours, default 30 days).",
		false, false, false), guarded(c, "create_snapshot", createSnapshot(c)))
	mcp.AddTool(s, billed(add("fork_sandbox", "Fork a sandbox into identical copies (costs money)",
		"Costs money: every copy is a sandbox billed per second, like create_sandbox, from its start until it is paused or deleted. Fork when the user wants several attempts from the same point, not to look something up. "+
			"Makes `count` (1 to 20) new sandboxes, each identical to a ready sandbox at this moment: the same files, memory and running processes. Each copy then carries on on its own; writes in one are not seen by the others or by the source. "+
			"The source keeps running; it pauses about a quarter of a second while its memory is copied. Copies are named <name_prefix>-1 and on and keep the source's size, network policy, spend cap and lifetime. "+
			"This call waits up to 45 seconds for the copies to be ready. A copy that could not be made is listed in `errors`; past the organization's running limit nothing is made and the error says how many fit. "+
			"A sandbox with a volume mounted cannot be forked. Delete the copies with delete_sandbox when the work is done, so billing stops.",
		false, false, true), "starts"), guarded(c, "fork_sandbox", forkSandbox(c)))
	mcp.AddTool(s, add("list_snapshots", "List sandbox snapshots",
		"List the organization's snapshots in every region, newest first, with the bytes they hold and the organization's snapshot limits. `sandbox_id` lists only the snapshots taken from that sandbox.",
		true, false, false), guarded(c, "list_snapshots", listSnapshots(c)))
	mcp.AddTool(s, add("get_snapshot", "Get a sandbox snapshot",
		"Read one snapshot: state, region, size, whether it holds memory and when it expires. For a snapshot still `creating` this waits up to 45 seconds for it to be ready.",
		true, false, false), guarded(c, "get_snapshot", getSnapshot(c)))
	mcp.AddTool(s, add("delete_snapshot", "Delete a sandbox snapshot",
		"Delete a snapshot. This cannot be undone: no new sandbox can start from it. Sandboxes already started from it keep running.",
		false, true, false), guarded(c, "delete_snapshot", deleteSnapshot(c)))
	mcp.AddTool(s, add("create_preview_url", "Open a preview URL to a sandbox port",
		"Create an HTTPS URL that proxies to a port inside a sandbox, for HTTP and WebSocket (a dev server, an API under test). "+
			"By default the URL is signed: it carries a token, and only someone who has the URL can reach the port. Use a signed URL unless the user asks for a public link. "+
			"`public` true makes the port reachable by anyone who has the URL, with no token: it is refused unless `confirm_public` is also true, which is only for when the user has said the port may be open to the internet, and it is refused for ports of remote shells, databases and control planes (22, 3306, 5432, 6379 and the like). "+
			"The URL stops working when it expires (ttl_minutes, default one day), when it is revoked, or when the sandbox is deleted; a paused sandbox answers 503 through it. The signed URL and its token are only returned here, not by list_preview_urls.",
		false, false, true), guarded(c, "create_preview_url", createPreviewURL(c)))
	mcp.AddTool(s, add("list_preview_urls", "List a sandbox's preview URLs",
		"List the live preview URLs of a sandbox: id, port, whether it is public and when it expires. Tokens are not listed, and `url` is only shown for public URLs.",
		true, false, false), guarded(c, "list_preview_urls", listPreviewURLs(c)))
	mcp.AddTool(s, add("revoke_preview_url", "Revoke a sandbox preview URL",
		"Revoke preview URLs on a sandbox port: the one `url_id` names, or every URL on the port without it. They stop working within a few seconds and cannot be restored. Returns how many were revoked.",
		false, true, false), guarded(c, "revoke_preview_url", revokePreviewURL(c)))
	registerSandboxProcessTools(s, c, add)
}

// --- handlers ---------------------------------------------------------------------------------

type createSandboxInput struct {
	Name           string   `json:"name,omitempty" jsonschema:"a label for your own use (up to 64 characters)"`
	TimeoutMinutes int      `json:"timeout_minutes,omitempty" jsonschema:"delete the sandbox this many minutes after create (default 60, at most 1440)"`
	MaxCostUSD     *float64 `json:"max_cost_usd,omitempty" jsonschema:"hard spend cap in US dollars (default 0.25, 0.01 to 25); the sandbox is paused before it would cost more"`
	Region         string   `json:"region,omitempty" jsonschema:"where the sandbox runs, a name from list_sandbox_regions such as us-west-2, us-east-1 or eu-central-1 (default the organization's default region); leave it out with snapshot_id"`
	SnapshotID     string   `json:"snapshot_id,omitempty" jsonschema:"start from this snapshot (an id from create_snapshot or list_snapshots) instead of a fresh image"`
	Size           string   `json:"size,omitempty" jsonschema:"the machine size (default x64-2x); list_sandbox_sizes shows what a region offers"`
	// Network and AllowedHosts are the sandbox's outbound network policy.
	Network      string   `json:"network,omitempty" jsonschema:"what the sandbox may connect out to: full (default, the internet), none (no outbound connections), or allowlist (only the hosts in allowed_hosts). Choose none or allowlist when the code or data in the sandbox is not trusted"`
	AllowedHosts []string `json:"allowed_hosts,omitempty" jsonschema:"with network allowlist: up to 64 host names (example.com), wildcard domains (*.example.com), IPv4 addresses or CIDR ranges the sandbox may reach"`
}

func createSandbox(c *Client) mcp.ToolHandlerFor[createSandboxInput, sandboxOut] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in createSandboxInput) (*mcp.CallToolResult, sandboxOut, error) {
		minutes := in.TimeoutMinutes
		if minutes == 0 {
			minutes = sandboxDefaultTimeoutMinutes
		}
		if minutes < 1 || minutes > sandboxMaxTimeoutMinutes {
			return nil, sandboxOut{}, fmt.Errorf("timeout_minutes must be 1 to %d", sandboxMaxTimeoutMinutes)
		}
		maxCost := sandboxDefaultMaxCostUSD
		if in.MaxCostUSD != nil {
			maxCost = *in.MaxCostUSD
		}
		if err := validMaxCost(maxCost); err != nil {
			return nil, sandboxOut{}, err
		}
		if len(in.Name) > 64 {
			return nil, sandboxOut{}, errors.New("name must be at most 64 characters")
		}
		if in.Region != "" && !sandboxRegionRe.MatchString(in.Region) {
			return nil, sandboxOut{}, errors.New("region must be a region name from list_sandbox_regions, such as us-west-2")
		}
		if in.SnapshotID != "" {
			if err := validSnapshotID(in.SnapshotID); err != nil {
				return nil, sandboxOut{}, err
			}
		}
		if in.Size != "" && !validSandboxSize(in.Size) {
			return nil, sandboxOut{}, fmt.Errorf("size must be one of %s", strings.Join(sandboxSizeNames(), ", "))
		}
		body := map[string]any{"timeoutSeconds": minutes * 60, "maxCostUsd": maxCost, "waitSeconds": 30,
			"metadata": map[string]string{"createdVia": "mcp"}}
		if in.Name != "" {
			body["name"] = in.Name
		}
		// The region is sent only when the caller names one: without it the
		// API picks the organization's default, or the snapshot's region.
		if in.Region != "" {
			body["region"] = in.Region
		}
		if in.SnapshotID != "" {
			body["snapshotId"] = in.SnapshotID
		}
		// Sent only when the caller chose one: absent, the API's default
		// size (x64-2x) applies.
		if in.Size != "" {
			body["size"] = in.Size
		}
		network, err := sandboxNetworkPolicy(in.Network, in.AllowedHosts)
		if err != nil {
			return nil, sandboxOut{}, err
		}
		// Sent only when the caller chose one: absent, the API's default
		// (full) applies.
		if network != nil {
			body["network"] = network
		}
		// A repeat of this same call (same request id, same arguments) must
		// answer with the first sandbox, not make a second one.
		ctx = withIdempotencyKey(ctx, createSandboxKey(c, req, body, time.Now()))
		var p platformSandbox
		if err := createSandboxOnce(ctx, c, body, &p); err != nil {
			return nil, sandboxOut{}, err
		}
		return nil, toSandboxOut(p), nil
	}
}

type runCommandInput struct {
	SandboxID      string            `json:"sandbox_id" jsonschema:"the sandbox id"`
	Command        string            `json:"command" jsonschema:"the shell command, run with bash -lc"`
	Cwd            string            `json:"cwd,omitempty" jsonschema:"working directory (default the root user's home)"`
	Env            map[string]string `json:"env,omitempty" jsonschema:"extra environment variables"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty" jsonschema:"kill the command after this long (default 300, at most 600; with background, default no limit, at most 86400)"`
	Background     bool              `json:"background,omitempty" jsonschema:"true: start the command and return its command_id at once, without waiting (for a server, a watcher or a long build); read its output with get_command_output, stop it with kill_command"`
}

func runCommand(c *Client) mcp.ToolHandlerFor[runCommandInput, commandOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in runCommandInput) (*mcp.CallToolResult, commandOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, commandOut{}, err
		}
		if strings.TrimSpace(in.Command) == "" {
			return nil, commandOut{}, errors.New("command is required")
		}
		if in.Background {
			if in.TimeoutSeconds < 0 || in.TimeoutSeconds > sandboxMaxBackgroundSeconds {
				return nil, commandOut{}, fmt.Errorf("timeout_seconds must be 1 to %d for a background command (leave it out for no limit)", sandboxMaxBackgroundSeconds)
			}
		} else if in.TimeoutSeconds < 0 || in.TimeoutSeconds > 600 {
			return nil, commandOut{}, errors.New("timeout_seconds must be 1 to 600")
		}
		body := map[string]any{"command": in.Command}
		if in.Background {
			// The API answers at once; waitSeconds would be ignored.
			body["background"] = true
		} else {
			body["waitSeconds"] = sandboxCommandWait
		}
		if in.Cwd != "" {
			body["cwd"] = in.Cwd
		}
		if len(in.Env) > 0 {
			body["env"] = in.Env
		}
		if in.TimeoutSeconds > 0 {
			body["timeoutSeconds"] = in.TimeoutSeconds
		}
		var p platformCommand
		if _, err := c.sandboxCall(ctx, http.MethodPost, "/api/v1/sandboxes/"+in.SandboxID+"/exec", nil, body, &p); err != nil {
			return nil, commandOut{}, err
		}
		return nil, toCommandOut(p), nil
	}
}

type commandResultInput struct {
	SandboxID string `json:"sandbox_id"`
	CommandID int64  `json:"command_id" jsonschema:"the command_id run_command returned"`
}

func getCommandResult(c *Client) mcp.ToolHandlerFor[commandResultInput, commandOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in commandResultInput) (*mcp.CallToolResult, commandOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, commandOut{}, err
		}
		if in.CommandID < 1 {
			return nil, commandOut{}, errors.New("command_id is required")
		}
		params := url.Values{"waitSeconds": {fmt.Sprint(sandboxCommandWait)}}
		var p platformCommand
		path := fmt.Sprintf("/api/v1/sandboxes/%s/commands/%d", in.SandboxID, in.CommandID)
		if _, err := c.sandboxCall(ctx, http.MethodGet, path, params, nil, &p); err != nil {
			return nil, commandOut{}, err
		}
		return nil, toCommandOut(p), nil
	}
}

type writeFileInput struct {
	SandboxID string `json:"sandbox_id"`
	Path      string `json:"path" jsonschema:"absolute path, such as /root/app/main.py"`
	Content   string `json:"content"`
	Encoding  string `json:"encoding,omitempty" jsonschema:"utf-8 (default) or base64"`
}

type writeFileOutput struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

func writeFile(c *Client) mcp.ToolHandlerFor[writeFileInput, writeFileOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in writeFileInput) (*mcp.CallToolResult, writeFileOutput, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, writeFileOutput{}, err
		}
		if !strings.HasPrefix(in.Path, "/") {
			return nil, writeFileOutput{}, errors.New("path must be absolute")
		}
		data := []byte(in.Content)
		switch in.Encoding {
		case "", "utf-8", "utf8":
		case "base64":
			b, err := base64.StdEncoding.DecodeString(in.Content)
			if err != nil {
				return nil, writeFileOutput{}, errors.New("content is not valid base64")
			}
			data = b
		default:
			return nil, writeFileOutput{}, errors.New("encoding must be utf-8 or base64")
		}
		if len(data) > sandboxMaxWriteBytes {
			return nil, writeFileOutput{}, fmt.Errorf("content is over %d MB", sandboxMaxWriteBytes>>20)
		}
		var p platformCommand
		path := "/api/v1/sandboxes/" + in.SandboxID + "/files"
		if _, err := c.sandboxCall(ctx, http.MethodPut, path, url.Values{"path": {in.Path}}, data, &p); err != nil {
			return nil, writeFileOutput{}, err
		}
		if p.State == "failed" {
			return nil, writeFileOutput{}, fmt.Errorf("could not write %s: %s", in.Path, p.Error)
		}
		n := p.Bytes
		if n == 0 {
			n = int64(len(data))
		}
		return nil, writeFileOutput{Path: in.Path, Bytes: n}, nil
	}
}

type readFileInput struct {
	SandboxID string `json:"sandbox_id"`
	Path      string `json:"path" jsonschema:"absolute path"`
}

type readFileOutput struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Encoding  string `json:"encoding" jsonschema:"utf-8, or base64 for binary data"`
	Bytes     int    `json:"bytes"`
	Truncated bool   `json:"truncated,omitempty" jsonschema:"the file is larger than the 1 MB returned"`
}

func readFile(c *Client) mcp.ToolHandlerFor[readFileInput, readFileOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in readFileInput) (*mcp.CallToolResult, readFileOutput, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, readFileOutput{}, err
		}
		if !strings.HasPrefix(in.Path, "/") {
			return nil, readFileOutput{}, errors.New("path must be absolute")
		}
		var raw []byte
		path := "/api/v1/sandboxes/" + in.SandboxID + "/files"
		if _, err := c.sandboxCall(ctx, http.MethodGet, path, url.Values{"path": {in.Path}}, nil, nil, &raw); err != nil {
			return nil, readFileOutput{}, err
		}
		out := readFileOutput{Path: in.Path, Bytes: len(raw)}
		if len(raw) > sandboxMaxReadBytes {
			raw, out.Truncated, out.Bytes = raw[:sandboxMaxReadBytes], true, sandboxMaxReadBytes
		}
		if utf8.Valid(raw) {
			out.Content, out.Encoding = string(raw), "utf-8"
		} else {
			out.Content, out.Encoding = base64.StdEncoding.EncodeToString(raw), "base64"
		}
		return nil, out, nil
	}
}

type listSandboxesInput struct{}

type listSandboxesOutput struct {
	Sandboxes          []sandboxOut `json:"sandboxes"`
	UnavailableRegions []string     `json:"unavailable_regions,omitempty" jsonschema:"regions that did not answer; their sandboxes are missing from the list"`
}

func listSandboxes(c *Client) mcp.ToolHandlerFor[listSandboxesInput, listSandboxesOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ listSandboxesInput) (*mcp.CallToolResult, listSandboxesOutput, error) {
		var p struct {
			Sandboxes          []platformSandbox `json:"sandboxes"`
			UnavailableRegions []string          `json:"unavailableRegions"`
		}
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/sandboxes", nil, nil, &p); err != nil {
			return nil, listSandboxesOutput{}, err
		}
		out := listSandboxesOutput{Sandboxes: make([]sandboxOut, 0, len(p.Sandboxes)), UnavailableRegions: p.UnavailableRegions}
		for _, s := range p.Sandboxes {
			out.Sandboxes = append(out.Sandboxes, toSandboxOut(s))
		}
		return nil, out, nil
	}
}

type sandboxIDInput struct {
	SandboxID string `json:"sandbox_id"`
}

func sandboxAction(c *Client, method, suffix string) mcp.ToolHandlerFor[sandboxIDInput, sandboxOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in sandboxIDInput) (*mcp.CallToolResult, sandboxOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, sandboxOut{}, err
		}
		var body any
		if method == http.MethodPost {
			body = map[string]any{}
		}
		var p platformSandbox
		if _, err := c.sandboxCall(ctx, method, "/api/v1/sandboxes/"+in.SandboxID+suffix, nil, body, &p); err != nil {
			return nil, sandboxOut{}, err
		}
		return nil, toSandboxOut(p), nil
	}
}

func pauseSandbox(c *Client) mcp.ToolHandlerFor[sandboxIDInput, sandboxOut] {
	return sandboxAction(c, http.MethodPost, "/pause")
}

func deleteSandbox(c *Client) mcp.ToolHandlerFor[sandboxIDInput, sandboxOut] {
	return sandboxAction(c, http.MethodDelete, "")
}

type resumeSandboxInput struct {
	SandboxID  string   `json:"sandbox_id"`
	MaxCostUSD *float64 `json:"max_cost_usd,omitempty" jsonschema:"set a new spend cap first (0.01 to 25); needed when the cap paused it"`
}

func resumeSandbox(c *Client) mcp.ToolHandlerFor[resumeSandboxInput, sandboxOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in resumeSandboxInput) (*mcp.CallToolResult, sandboxOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, sandboxOut{}, err
		}
		body := map[string]any{}
		if in.MaxCostUSD != nil {
			if err := validMaxCost(*in.MaxCostUSD); err != nil {
				return nil, sandboxOut{}, err
			}
			body["maxCostUsd"] = *in.MaxCostUSD
		}
		var p platformSandbox
		if _, err := c.sandboxCall(ctx, http.MethodPost, "/api/v1/sandboxes/"+in.SandboxID+"/resume", nil, body, &p); err != nil {
			return nil, sandboxOut{}, err
		}
		return nil, toSandboxOut(p), nil
	}
}

// --- regions ----------------------------------------------------------------------------------

type sandboxRegionOut struct {
	Name      string `json:"name" jsonschema:"the value for create_sandbox's region argument"`
	Label     string `json:"label,omitempty"`
	Available bool   `json:"available" jsonschema:"false: not offered yet, a create there is refused"`
	Default   bool   `json:"default,omitempty" jsonschema:"where a create with no region goes for this organization"`
}

type listSandboxRegionsOutput struct {
	Regions []sandboxRegionOut `json:"regions"`
}

func listSandboxRegions(c *Client) mcp.ToolHandlerFor[struct{}, listSandboxRegionsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listSandboxRegionsOutput, error) {
		// The wire names are the output's own (name, label, available, default).
		var p listSandboxRegionsOutput
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/sandboxes/regions", nil, nil, &p); err != nil {
			return nil, listSandboxRegionsOutput{}, err
		}
		if p.Regions == nil {
			p.Regions = []sandboxRegionOut{}
		}
		return nil, p, nil
	}
}

// --- snapshots --------------------------------------------------------------------------------

type createSnapshotInput struct {
	SandboxID string `json:"sandbox_id" jsonschema:"the ready or paused sandbox to snapshot"`
	Name      string `json:"name,omitempty" jsonschema:"a label for your own use (up to 64 characters)"`
	Memory    *bool  `json:"memory,omitempty" jsonschema:"true (default): disk and memory, running processes resume. false: filesystem only, sandboxes boot fresh from the disk"`
	TTLHours  int    `json:"ttl_hours,omitempty" jsonschema:"delete the snapshot this many hours after it is made (1 to 2160; default 30 days)"`
}

func createSnapshot(c *Client) mcp.ToolHandlerFor[createSnapshotInput, snapshotOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in createSnapshotInput) (*mcp.CallToolResult, snapshotOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, snapshotOut{}, err
		}
		if len(in.Name) > 64 {
			return nil, snapshotOut{}, errors.New("name must be at most 64 characters")
		}
		if in.TTLHours < 0 || in.TTLHours > snapshotMaxTTLHours {
			return nil, snapshotOut{}, fmt.Errorf("ttl_hours must be 1 to %d", snapshotMaxTTLHours)
		}
		body := map[string]any{"waitSeconds": sandboxAPIWait, "metadata": map[string]string{"createdVia": "mcp"}}
		if in.Name != "" {
			body["name"] = in.Name
		}
		// Sent only when the caller chose: absent, the API saves disk and memory.
		if in.Memory != nil {
			body["memory"] = *in.Memory
		}
		if in.TTLHours > 0 {
			body["ttlSeconds"] = in.TTLHours * 3600
		}
		var p platformSnapshot
		if _, err := c.sandboxCall(ctx, http.MethodPost, "/api/v1/sandboxes/"+in.SandboxID+"/snapshots", nil, body, &p); err != nil {
			return nil, snapshotOut{}, err
		}
		return nil, toSnapshotOut(p), nil
	}
}

type forkSandboxInput struct {
	SandboxID  string `json:"sandbox_id" jsonschema:"the ready sandbox to fork"`
	Count      int    `json:"count" jsonschema:"how many copies to make, 1 to 20"`
	NamePrefix string `json:"name_prefix,omitempty" jsonschema:"copies are named <name_prefix>-1 and on (default: the source's name, else fork)"`
}

type forkErrorOut struct {
	Index  int    `json:"index" jsonschema:"the copy's number (its name's suffix)"`
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
}

type forkSandboxOut struct {
	SourceID       string         `json:"source_id"`
	SourceFrozenMs int64          `json:"source_frozen_ms" jsonschema:"how long the source was paused while its memory was copied"`
	Sandboxes      []sandboxOut   `json:"sandboxes" jsonschema:"the copies, in order of their number"`
	Errors         []forkErrorOut `json:"errors" jsonschema:"the copies that could not be made"`
}

// sandboxForkMax must match the Platform API's.
const sandboxForkMax = 20

func forkSandbox(c *Client) mcp.ToolHandlerFor[forkSandboxInput, forkSandboxOut] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in forkSandboxInput) (*mcp.CallToolResult, forkSandboxOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, forkSandboxOut{}, err
		}
		if in.Count < 1 || in.Count > sandboxForkMax {
			return nil, forkSandboxOut{}, fmt.Errorf("count must be 1 to %d", sandboxForkMax)
		}
		if len(in.NamePrefix) > 56 {
			return nil, forkSandboxOut{}, errors.New("name_prefix must be at most 56 characters")
		}
		body := map[string]any{"count": in.Count, "waitSeconds": sandboxAPIWait, "metadata": map[string]string{"createdVia": "mcp"}}
		if in.NamePrefix != "" {
			body["namePrefix"] = in.NamePrefix
		}
		ctx = withIdempotencyKey(ctx, toolCallKey("fork_sandbox", c, req, map[string]any{"sandbox": in.SandboxID, "body": body}, time.Now()))
		var p struct {
			SourceID       string            `json:"sourceId"`
			SourceFrozenMs int64             `json:"sourceFrozenMs"`
			Sandboxes      []platformSandbox `json:"sandboxes"`
			Errors         []forkErrorOut    `json:"errors"`
		}
		if _, err := c.sandboxCall(ctx, http.MethodPost, "/api/v1/sandboxes/"+in.SandboxID+"/fork", nil, body, &p); err != nil {
			return nil, forkSandboxOut{}, err
		}
		out := forkSandboxOut{SourceID: p.SourceID, SourceFrozenMs: p.SourceFrozenMs, Sandboxes: []sandboxOut{}, Errors: p.Errors}
		for _, s := range p.Sandboxes {
			out.Sandboxes = append(out.Sandboxes, toSandboxOut(s))
		}
		if out.Errors == nil {
			out.Errors = []forkErrorOut{}
		}
		return nil, out, nil
	}
}

type listSnapshotsInput struct {
	SandboxID string `json:"sandbox_id,omitempty" jsonschema:"only the snapshots taken from this sandbox"`
}

type snapshotLimitsOut struct {
	MaxSnapshots     int64   `json:"max_snapshots,omitempty"`
	MaxTotalBytes    int64   `json:"max_total_bytes,omitempty"`
	MaxSnapshotBytes int64   `json:"max_snapshot_bytes,omitempty"`
	GBHoursThisMonth float64 `json:"gb_hours_this_month,omitempty" jsonschema:"snapshot storage this calendar month (UTC), in GB-hours"`
}

type listSnapshotsOutput struct {
	Snapshots          []snapshotOut      `json:"snapshots"`
	TotalBytes         int64              `json:"total_bytes" jsonschema:"bytes held by ready and creating snapshots"`
	Limits             *snapshotLimitsOut `json:"limits,omitempty"`
	UnavailableRegions []string           `json:"unavailable_regions,omitempty" jsonschema:"regions that did not answer; their snapshots are missing from the list"`
}

func listSnapshots(c *Client) mcp.ToolHandlerFor[listSnapshotsInput, listSnapshotsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in listSnapshotsInput) (*mcp.CallToolResult, listSnapshotsOutput, error) {
		var params url.Values
		if in.SandboxID != "" {
			if err := validSandboxID(in.SandboxID); err != nil {
				return nil, listSnapshotsOutput{}, err
			}
			params = url.Values{"sandboxId": {in.SandboxID}}
		}
		var p struct {
			Snapshots  []platformSnapshot `json:"snapshots"`
			TotalBytes int64              `json:"totalBytes"`
			Limits     *struct {
				MaxSnapshots     int64   `json:"maxSnapshots"`
				MaxTotalBytes    int64   `json:"maxTotalBytes"`
				MaxSnapshotBytes int64   `json:"maxSnapshotBytes"`
				GBHoursThisMonth float64 `json:"gbHoursThisMonth"`
			} `json:"limits"`
			UnavailableRegions []string `json:"unavailableRegions"`
		}
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/snapshots", params, nil, &p); err != nil {
			return nil, listSnapshotsOutput{}, err
		}
		out := listSnapshotsOutput{Snapshots: make([]snapshotOut, 0, len(p.Snapshots)), TotalBytes: p.TotalBytes,
			UnavailableRegions: p.UnavailableRegions}
		for _, sn := range p.Snapshots {
			out.Snapshots = append(out.Snapshots, toSnapshotOut(sn))
		}
		if l := p.Limits; l != nil {
			out.Limits = &snapshotLimitsOut{MaxSnapshots: l.MaxSnapshots, MaxTotalBytes: l.MaxTotalBytes,
				MaxSnapshotBytes: l.MaxSnapshotBytes, GBHoursThisMonth: l.GBHoursThisMonth}
		}
		return nil, out, nil
	}
}

type snapshotIDInput struct {
	SnapshotID string `json:"snapshot_id" jsonschema:"a snapshot id from create_snapshot or list_snapshots"`
}

func getSnapshot(c *Client) mcp.ToolHandlerFor[snapshotIDInput, snapshotOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in snapshotIDInput) (*mcp.CallToolResult, snapshotOut, error) {
		if err := validSnapshotID(in.SnapshotID); err != nil {
			return nil, snapshotOut{}, err
		}
		// Answered at once unless the snapshot is still creating.
		params := url.Values{"waitFor": {"ready"}, "timeout": {fmt.Sprint(sandboxAPIWait)}}
		var p platformSnapshot
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/snapshots/"+in.SnapshotID, params, nil, &p); err != nil {
			return nil, snapshotOut{}, err
		}
		return nil, toSnapshotOut(p), nil
	}
}

func deleteSnapshot(c *Client) mcp.ToolHandlerFor[snapshotIDInput, snapshotOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in snapshotIDInput) (*mcp.CallToolResult, snapshotOut, error) {
		if err := validSnapshotID(in.SnapshotID); err != nil {
			return nil, snapshotOut{}, err
		}
		var p platformSnapshot
		if _, err := c.sandboxCall(ctx, http.MethodDelete, "/api/v1/snapshots/"+in.SnapshotID, nil, nil, &p); err != nil {
			return nil, snapshotOut{}, err
		}
		return nil, toSnapshotOut(p), nil
	}
}

// --- preview URLs -----------------------------------------------------------------------------

func previewPortPath(sandboxID string, port int) string {
	return fmt.Sprintf("/api/v1/sandboxes/%s/ports/%d/url", sandboxID, port)
}

type createPreviewURLInput struct {
	SandboxID string `json:"sandbox_id"`
	Port      int    `json:"port" jsonschema:"the port inside the sandbox (1 to 65535)"`
	Public    bool   `json:"public,omitempty" jsonschema:"true: anyone who has the URL can reach the port, with no token (default false: a signed URL); needs confirm_public"`
	// ConfirmPublic makes a public URL a deliberate second step.
	ConfirmPublic bool `json:"confirm_public,omitempty" jsonschema:"must be true together with public: set it only after the user has said this port may be reachable from the internet with no token"`
	TTLMinutes    int  `json:"ttl_minutes,omitempty" jsonschema:"the URL expires this many minutes after it is created (1 to 10080; default one day)"`
}

func createPreviewURL(c *Client) mcp.ToolHandlerFor[createPreviewURLInput, previewURLOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in createPreviewURLInput) (*mcp.CallToolResult, previewURLOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, previewURLOut{}, err
		}
		if err := validPort(in.Port); err != nil {
			return nil, previewURLOut{}, err
		}
		if in.TTLMinutes < 0 || in.TTLMinutes > previewMaxTTLMinutes {
			return nil, previewURLOut{}, fmt.Errorf("ttl_minutes must be 1 to %d", previewMaxTTLMinutes)
		}
		if in.ConfirmPublic && !in.Public {
			return nil, previewURLOut{}, errors.New("confirm_public only applies with public: true; leave both out for a signed URL")
		}
		if in.Public {
			// A public URL is refused for the ports of services that are
			// commonly open with no authentication, and is otherwise a
			// second, explicit step.
			if what, sensitive := sensitivePublicPorts[in.Port]; sensitive {
				return nil, previewURLOut{}, fmt.Errorf("port %d (%s) cannot have a public URL. Create a signed URL instead (leave public out): only someone who has that URL can reach the port", in.Port, what)
			}
			if !in.ConfirmPublic {
				return nil, previewURLOut{}, fmt.Errorf("a public URL lets anyone who has it reach port %d of the sandbox with no token. Nothing was created. If the user has said this port may be open to the internet, call again with public: true and confirm_public: true; otherwise leave public out for a signed URL", in.Port)
			}
		}
		body := map[string]any{"public": in.Public}
		if in.TTLMinutes > 0 {
			body["ttlSeconds"] = in.TTLMinutes * 60
		}
		var p platformPreviewURL
		if _, err := c.sandboxCall(ctx, http.MethodPost, previewPortPath(in.SandboxID, in.Port), nil, body, &p); err != nil {
			return nil, previewURLOut{}, err
		}
		out := toPreviewURLOut(p)
		// Said from what the API answered, not from what was asked for.
		if out.Public {
			out.Notice = publicPreviewNotice
		}
		return nil, out, nil
	}
}

type listPreviewURLsOutput struct {
	URLs []previewURLOut `json:"urls"`
}

func listPreviewURLs(c *Client) mcp.ToolHandlerFor[sandboxIDInput, listPreviewURLsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in sandboxIDInput) (*mcp.CallToolResult, listPreviewURLsOutput, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, listPreviewURLsOutput{}, err
		}
		var p struct {
			URLs []platformPreviewURL `json:"urls"`
		}
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/sandboxes/"+in.SandboxID+"/urls", nil, nil, &p); err != nil {
			return nil, listPreviewURLsOutput{}, err
		}
		out := listPreviewURLsOutput{URLs: make([]previewURLOut, 0, len(p.URLs))}
		for _, u := range p.URLs {
			out.URLs = append(out.URLs, toPreviewURLOut(u))
		}
		return nil, out, nil
	}
}

type revokePreviewURLInput struct {
	SandboxID string `json:"sandbox_id"`
	Port      int    `json:"port" jsonschema:"the port the URL points at (1 to 65535)"`
	URLID     string `json:"url_id,omitempty" jsonschema:"the id of the one URL to revoke, from create_preview_url or list_preview_urls; without it every URL on the port is revoked"`
}

type revokePreviewURLOutput struct {
	Revoked int `json:"revoked" jsonschema:"how many URLs were revoked"`
}

func revokePreviewURL(c *Client) mcp.ToolHandlerFor[revokePreviewURLInput, revokePreviewURLOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in revokePreviewURLInput) (*mcp.CallToolResult, revokePreviewURLOutput, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, revokePreviewURLOutput{}, err
		}
		if err := validPort(in.Port); err != nil {
			return nil, revokePreviewURLOutput{}, err
		}
		var params url.Values
		if in.URLID != "" {
			if !previewURLIDRe.MatchString(in.URLID) {
				return nil, revokePreviewURLOutput{}, errors.New("url_id must be a preview URL id from create_preview_url or list_preview_urls")
			}
			params = url.Values{"id": {in.URLID}}
		}
		var out revokePreviewURLOutput
		if _, err := c.sandboxCall(ctx, http.MethodDelete, previewPortPath(in.SandboxID, in.Port), params, nil, &out); err != nil {
			return nil, revokePreviewURLOutput{}, err
		}
		return nil, out, nil
	}
}
