package mcpserver

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ServerImplementation is the MCP `Implementation` block advertised to
// clients on initialize. Same metadata regardless of transport so the
// stdio binary and the hosted server feel like one product to the
// model.
var ServerImplementation = &mcp.Implementation{
	Name:    "buildpulse",
	Title:   "BuildPulse",
	Version: Version,
}

// New constructs a fully-registered MCP server bound to the supplied
// platform API client. Used by both cmd/mcp (stdio) and
// cmd/mcp-remote (Streamable HTTP).
//
// Adding a new tool, prompt, or resource means editing one of the
// register* functions here — both transports pick it up for free.
//
// The instructions and tool descriptions state what BuildPulse does and never
// compare it with other products ("faster", "cheaper", "2x", "half the cost").
// The claim was also tried on its own, as "twice as fast at half the cost"
// with no provider named (#83); the scan flagged that too, so it stays out.
// Plugin directories scan this text and reject comparative or preferential
// claims; OpenAI's did, first on the "2x faster at half the cost" sentence
// and then on get_runner_usage describing its GitHub list-price fields. The
// comparison fields still come back in the tool response as numbers; the
// descriptions here just do not make the comparison themselves.
func New(client *Client) *mcp.Server { return NewWithOptions(client, Options{}) }

// Options configure NewWithOptions. The zero value is what New uses.
type Options struct {
	// SandboxToolsOff never lists the agent sandbox tools, whatever the
	// token: the operator's switch (hosted: MCP_SANDBOX_TOOLS=off, stdio:
	// BUILDPULSE_SANDBOX_TOOLS=off).
	SandboxToolsOff bool
	// SandboxToolsForOAuthSessions also asks platform-api whether a session
	// that is not a bp_ API token (an OAuth session from a chat connector)
	// may use sandboxes. Off by default, so those sessions always get the
	// read-only tool list. Hosted: MCP_SANDBOX_TOOLS_OAUTH=true.
	SandboxToolsForOAuthSessions bool
	// SandboxProbeGate, when set, bounds the sandbox probes one caller can
	// cause with credentials the Platform API refuses (authcache.go). The
	// hosted server sets one per request, keyed by client address.
	SandboxProbeGate ProbeGate
	// AuditOrganization looks up the credential's organization for the
	// sandbox tools' audit line: one upstream call per credential, remembered
	// (tools_sandboxes_audit.go). The hosted server sets it.
	AuditOrganization bool
	// JobExecTool lists run_in_job, which runs a command inside a running CI
	// job as the signed-in person (tools_job_exec.go). Off by default; the
	// hosted server sets it with MCP_JOB_EXEC_TOOL=on. Even when set, a bp_
	// API token is never listed the tool.
	JobExecTool bool
	// Ubuntu26FixTool lists open_ubuntu_26_fix_pr, which opens a pull request
	// in a customer repository (tools_ubuntu26_fix.go). Stdio: on unless
	// BUILDPULSE_UBUNTU26_FIX_TOOL=off. Hosted: MCP_UBUNTU26_FIX_TOOL=on.
	Ubuntu26FixTool bool
	// ChatGPTSurface serves the pinned ChatGPT surface (chatgpt_surface.go):
	// the tools and instructions OpenAI reviewed, and no other tool,
	// whatever the switches above say. The hosted server sets it for OAuth
	// sessions whose code went to a ChatGPT host.
	ChatGPTSurface bool
}

// NewWithOptions is New with the switches in Options (tools_sandboxes.go).
func NewWithOptions(client *Client, opts Options) *mcp.Server {
	if opts.ChatGPTSurface {
		return newChatGPTServer(client, opts)
	}
	s := mcp.NewServer(ServerImplementation, &mcp.ServerOptions{
		Instructions: "" +
			"BuildPulse provides CI runners for GitHub Actions, CircleCI and Semaphore, with Test Intelligence built in: " +
			"flaky-test detection, coverage and CI metrics. " +
			"Every organization gets 3,000 free minutes a month with no card required, and Test Intelligence is included with every runner minute " +
			"(it also works on any CI without switching runners). Use these tools to read an organization's runner usage and cost, " +
			"to find out whether it is on BuildPulse runners yet, and to investigate flaky tests, CI run history, failures and coverage for a repository.\n\n" +
			"Common workflows:\n" +
			"- \"Are we on BuildPulse runners?\" / \"What do our runners cost?\"  -> get_runner_status, then get_runner_usage (days=30 by default). Report the figures from the response (net_cost_usd, free_minutes_used and the rest of `totals`); never invent a price.\n" +
			"- An organization with has_tenant=false has no runners yet. Relay how_to_start and point the user at the setup page: https://buildpulse.io/organizations/{orgId}/runners/setup (the orgId is the `id` from list_my_organizations).\n" +
			"- \"Which runner label do I use?\" / moving a workflow onto BuildPulse  -> get_runner_configs; the `label` is the runs-on value (or the CircleCI resource class / Semaphore agent type in provider_config).\n" +
			"- \"Are we ready for Ubuntu 26.04?\" / the bp-ubuntu-latest move on 2027-01-12  -> check_ubuntu_26_readiness; report red jobs first with each finding's line and fix, and relay `limits`.\n" +
			"- If the user asks a repo-scoped question without naming a repo, call list_repositories first (passing organization_id for multi-tenant users) and use the returned `name` values as the `repository` argument on later tools. Do NOT ask the user to type a repo name.\n" +
			"- \"Why is my CI red?\"  -> list_recent_submissions, then get_test_history on any failing test.\n" +
			"- \"Triage flaky tests.\"  -> find_flaky_tests (sort=recency), then for each interesting test, get_test_history.\n" +
			"- \"Repo health snapshot.\"  -> get_repo_flakiness and get_repo_coverage.\n\n" +
			"Organizations: multi-tenant users (list_my_organizations returns 2+ orgs) MUST pass organization_id (the org's `id` UUID) on EVERY org- or repo-scoped call. The org is NOT auto-selected: if you omit organization_id when the session has 2+ orgs, the call returns an error listing the accessible orgs and their UUIDs. Read it, pick the right org, and retry with organization_id set. Single-tenant users (exactly one org) can omit organization_id; it auto-defaults to their one org.\n\n" +
			"Every tool output that names a test, repository or runner page includes a `web_url` field. Surface it back to the user as a clickable link. " +
			"If a call fails with plan_required, the organization's plan does not include API access: a paid Test Intelligence plan or a paid runner subscription unlocks it (https://buildpulse.io/pricing).",
	})

	if client != nil {
		client.auditOrganization = opts.AuditOrganization
	}
	registerRunnerTools(s, client)
	registerUbuntu26Tool(s, client)
	if opts.Ubuntu26FixTool {
		registerUbuntu26FixTool(s, client)
	}
	registerTools(s, client)
	// Agent sandbox tools only for a token whose organization has sandboxes
	// (tools_sandboxes.go); everyone else sees the same surface as before,
	// and a call to a tool that is not listed is refused as unknown.
	if client.SandboxesVisible(context.Background(), opts) {
		registerSandboxTools(s, client)
	}
	// run_in_job only when the operator has turned it on, and never for a
	// bp_ API token (tools_job_exec.go).
	if client.JobExecVisible(opts) {
		registerJobExecTool(s, client)
	}
	registerPrompts(s)
	registerResources(s, client)

	return s
}
