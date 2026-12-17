# Security — BuildPulse MCP

This is the threat model for the BuildPulse MCP server. It describes what the
server actually is, what we defend, and what we will not do because it would
break real users.

To report a vulnerability, email <security@buildpulse.io>. Please do not open
a public GitHub issue for security reports.

## What this MCP is

A **read-only, domain-scoped proxy** to the BuildPulse Platform API. Thirteen
tools (`get_runner_status`, `get_runner_usage`, `get_runner_configs`,
`check_ubuntu_26_readiness`, `list_my_organizations`, `list_repositories`, `find_flaky_tests`,
`get_test_history`, `list_recent_submissions`, `get_submission_test_results`,
`get_recent_failures`, `get_repo_flakiness`, `get_repo_coverage`) plus two
resource templates. There is no fetch-URL, shell, filesystem, or write tool.

Two transports share that surface:

| Transport | Binary | Credential | Who it talks to |
|-----------|--------|------------|-----------------|
| stdio | `cmd/mcp` (`npx @buildpulse/mcp`) | `BUILDPULSE_TOKEN` on the user's machine | `PLATFORM_API_URL` (default production) |
| Streamable HTTP | `cmd/mcp-remote` (`mcp.buildpulse.io`) | Bearer API token or OAuth `mcpSession` | Host-pinned Platform API only |

**platform-api is the authorization authority.** MCP forwards the session
token; platform-api resolves it to an organization (or a membership set) and
scopes every analytics query. MCP must not invent a second policy that
contradicts that, but it *does* validate arguments and pin egress so a
compromised agent cannot aim HTTP somewhere else.

The one exception is the agent sandbox tools (below): they are write tools,
offered only to a `bp_` token with the `sandbox:write` scope in an
organization that has sandboxes. Every other session sees the read-only
surface this document describes, unchanged.

A second one exists only when the operator of the hosted server turns it on:
`run_in_job`, which runs a command inside a running CI job as the signed-in
person (see "Running a command in a running job" below). It is off by
default.

## Trust boundaries

1. **The model is untrusted.** Tool schemas are advertised on purpose (MCP).
   Sequential "recon" (`list_my_organizations` → `list_repositories` →
   `find_flaky_tests`) is the supported product workflow, not an anomaly.
2. **A valid token is the blast radius.** Prompt injection can make the agent
   exfiltrate *that tenant's* data through chat or another client tool. We
   cannot stop a user-authorized read of the user's own org. We **can** stop
   that session from reading another customer's org.
3. **stdio vs hosted.** stdio runs as the user; a stolen laptop token is an
   org-admin problem, same as a stolen API token in CI. Hosted MCP adds
   OAuth, short-lived `mcpSessions`, and a public HTTP endpoint — pin egress
   there so the task cannot be turned into an open proxy.

## Attacks we take seriously

- **Cross-tenant `organization_id`.** An mcpSession lists every org the user
  belongs to. A prompt-injected agent might pass a *foreign* UUID. platform-api
  must 401 unless that UUID is in `mcpSessions.organizationIds`. Single-org
  API tokens must 401 on a mismatched `organization_id` rather than ignore it.
  Locked by tests in platform-api (`apiTokenOrgMatches`,
  `mcpSessionTargetOrg`) and by UUID validation at the MCP edge.
- **Path / host tricks in tool args.** `owner`, `name`, `repository`, and IDs
  are interpolated into URLs. Reject `..`, `/`, `@`, and non-hex ObjectIds so
  arguments cannot change host or escape `/api`.
- **Oversized windows.** `limit` / `submissions` above the documented max are
  errors, not silent clamps — agents get a retryable message; we do not open
  a bulk-dump path by accident.
- **Off-host HTTP.** `Client.Get` only requests `/api` on the configured base
  URL and refuses redirects to another host. `mcp-remote` will not start
  unless `PLATFORM_API_URL` is `https://platform.buildpulse.io` or
  `https://platform.dev.buildpulse.io` (Terraform enforces the same).

Fargate does not expose EC2 IMDS (`169.254.169.254`) the way EC2 does; the
application pin is still the control that matters if `PLATFORM_API_URL` were
ever mis-set.

## What we will not do (on purpose)

These ideas show up in generic "secure your MCP" write-ups. They assume
write/fetch/code-exec tools we do not ship, and they would kneecap triage:

- **Human-in-the-loop on read tools.** Confirming every `find_flaky_tests`
  call breaks Cursor/Claude. Confirmation belongs on the write tools (the
  agent sandbox tools declare their hints for that).
- **Hiding tool lists or blocking multi-step sessions.** That *is* how
  customers use the product.
- **Session-kill on "intent change."** Power users chain many reads after a
  quiet start. Prefer generous rate limits (implemented: 120 tool calls per
  token per minute, retryable tool result, session stays up) over killing
  the session.

## Agent sandbox tools

Twenty-six tools (`create_sandbox`, `run_command`, `get_command_result`,
`get_command_output`, `kill_command`, `list_processes`, `write_file`,
`read_file`, `list_sandboxes`, `pause_sandbox`, `resume_sandbox`,
`restart_sandbox`, `delete_sandbox`, `list_sandbox_regions`,
`list_sandbox_sizes`, `create_snapshot`, `list_snapshots`, `get_snapshot`,
`delete_snapshot`, `create_preview_url`, `list_preview_urls`,
`revoke_preview_url`, `create_volume`, `list_volumes`, `get_volume`,
`delete_volume`) drive
BuildPulse agent sandboxes through the Platform API. They change state and
cost money, so they are held to different rules from the read tools:

- **Who is offered them.** Only a session for which the Platform API answers
  a sandbox quote: the organization has sandboxes and the credential carries
  the `sandbox:write` scope. For a `bp_` API token the scope is chosen when
  the token is created and is absent from every other token. For an OAuth
  session it is the sandbox grant below. The answer is cached per token
  (5 minutes when offered, 1 minute when not). Any other answer, a timeout
  included, hides them. A tool that is not offered is not registered, so a
  call to it is refused as unknown. `internal/mcpserver/tools_sandboxes.go`.
- **The sandbox grant for OAuth sessions.** A chat connector's session is
  read-only unless its user chose otherwise on the consent screen
  (`cmd/mcp-remote/sandbox_grant.go`):
  - The choice appears only when the operator's switch for the client's
    surface is on, and only to a user who is an owner or admin of an
    organization, the roles that may create a `sandbox:write` token.
  - The default is "No sandboxes. Read access only." The other options each
    name one organization that will be charged. The page says that sandboxes
    cost money and states the caps below.
  - The client's requested scope is ignored: asking for `sandbox:write`
    grants nothing without the choice. A posted choice the page did not
    offer refuses the whole approval.
  - The organization is fixed by the choice. Sandbox tools take no
    organization argument, and the Platform API refuses a sandbox call that
    names another organization, so a model cannot move a sandbox or its bill.
  - The grant is decided again when the code is exchanged and at every
    refresh (at most an hour apart): the switch must still be on and the
    user still an owner or admin there. A failed lookup mints a read-only
    session.
  - A session cannot change the organization's monthly sandbox cap, and
    cannot create or resume a sandbox without a spend cap. The Platform API
    enforces both for every OAuth session, so a session token used outside
    this server gets no more.
- **One switch per client surface.** `MCP_SANDBOX_TOOLS_OAUTH=true` opens the
  choice to general MCP clients; `MCP_SANDBOX_TOOLS_CHATGPT=true` opens it to
  ChatGPT. The surface is the host the authorization code is delivered to
  (`chatgpt.com`, `openai.com` and their subdomains are ChatGPT), never the
  client's name: a client cannot receive a code on a host it does not
  control. With the ChatGPT switch unset, a ChatGPT session's consent screen
  and tool list are exactly the read-only ones.
- **Operator switch.** `MCP_SANDBOX_TOOLS=off` (hosted) or
  `BUILDPULSE_SANDBOX_TOOLS=off` (stdio) removes them for everyone.
- **Prompt injection can spend money, within the caps.** Text a model reads
  (a test name, a file in a repository, command output) can ask it to create
  sandboxes. What bounds that: each sandbox's spend cap and lifetime, the
  organization's limit on sandboxes running at once, its monthly cap if one
  is set, and the client's own approval prompt, which shows the tool title
  ("Create an agent sandbox (costs money)").
- **A chat cannot leave a machine billing.** Every sandbox created here has
  a lifetime (default 60 minutes, at most 24 hours) and a hard spend cap
  (default $0.25, at most $25), and the platform pauses an idle sandbox
  after 15 minutes. The caps are enforced by the platform, not by this
  server.
- **The sandbox is the blast radius of `run_command`.** Commands run inside
  the customer's own microVM, never on the MCP server and never on the
  user's computer. Prompt injection can make an agent run anything there and
  read anything in it, so a sandbox should hold only what the task needs.
- **Preview URLs are signed by default.** `create_preview_url` returns a URL
  with a token. A public URL is a second, explicit step: `public: true` is
  refused unless `confirm_public: true` is sent with it, it is refused
  outright for the ports of remote shells, databases and control planes
  (22, 3306, 5432, 6379 and the like), and the result of a public URL says in
  plain words that anyone who has it can reach the port. Every URL expires
  and can be revoked.
- **Outbound network policy.** `create_sandbox` takes `network`: `full` (the
  default), `none`, or `allowlist` with `allowed_hosts`. The result reports
  the policy the API applied.
- **Sandbox output is data.** The tools that return sandbox content
  (`run_command`, `get_command_result`, `get_command_output`, `kill_command`,
  `read_file`) say in their description
  that it is untrusted and must not be followed as instructions.
- **A repeated create makes one sandbox.** The create's idempotency key is
  derived from the credential, the client's session id, the JSON-RPC request
  id, the arguments and a ten-minute window, so the same call sent twice
  returns the first sandbox. A call with no session id gets a random key:
  two clients that share a token are never handed each other's sandbox.
- **Arguments never choose the host.** Sandbox, snapshot and URL ids, volume
  ids and names, ports and region names are checked against fixed patterns before they are put in
  a path or query, and requests go only to `/api` on the pinned Platform API.
- **Annotations.** Tools that remove something (`delete_sandbox`,
  `delete_snapshot`, `delete_volume`, `revoke_preview_url`, `kill_command`, and
  `restart_sandbox`, which ends every process) declare `destructiveHint`, so
  clients that confirm destructive calls will ask first; so do `run_command`
  and `write_file`, which can remove or replace files inside the sandbox.
  `create_sandbox`, `run_command` and `create_preview_url` declare
  `openWorldHint`. MCP has no cost annotation, so the two tools that start
  or restart billing (`create_sandbox`, `resume_sandbox`) say so in their
  title and in the first words of their description, and the tools that
  change billing carry `_meta["io.buildpulse/billing"]` (`starts`,
  `restarts`, `stops`).

## Opening a fix pull request (`open_ubuntu_26_fix_pr`)

`open_ubuntu_26_fix_pr` is the one tool that writes to a customer repository,
through the Platform API's `POST /api/v1/runners/ubuntu-26-readiness/fix-pr`.
What it can write is fixed by the server, not by the caller: the caller picks
an action per job (`try-26`, `fix`, `keep-24`, `skip`), never file content.
It writes one branch, `buildpulse/ubuntu-26-04`, and one pull request, both
through the organization's own BuildPulse GitHub App installation; it never
commits to the base branch. Without `confirm` it only previews. With
`confirm: true` it needs the preview's `fingerprint`, and the pull request
opens only if a fresh plan is byte for byte the same. The hosted server lists
it only with `MCP_UBUNTU26_FIX_TOOL=on`; the stdio server lists it unless
`BUILDPULSE_UBUNTU26_FIX_TOOL=off`. `internal/mcpserver/tools_ubuntu26_fix.go`.

## Running a command in a running job (`run_in_job`)

`run_in_job` runs one shell command inside a CI job that is running on
BuildPulse runners, through the Platform API's
`POST /api/v1/runners/debug/exec`, and returns its exit code and output. It
is the most this server can do, so several parties each have to say yes
before it does anything:

- **Operator switch.** The tool is registered only when the hosted server
  runs with `MCP_JOB_EXEC_TOOL=on`. Unset, no session is listed it, the OAuth
  issuer neither advertises nor grants the scope below, and the surface is
  the one this document describes above. The stdio server never has it.
  `internal/mcpserver/tools_job_exec.go`.
- **A person, not an organization.** The command runs as the person who
  signed in with OAuth. A `bp_` API token is never listed the tool. A legacy
  40-hex API token cannot be told from an OAuth session by this server, so it
  is listed the tool, and the Platform API refuses its calls
  (`person_required`).
- **A permission the person approved.** The session must carry the
  `buildpulse.jobs.exec` scope. The issuer grants it only when the client
  asked for it and the person approved a consent screen that says "Run
  commands inside your running CI jobs, as you". It is stored on the session
  (`mcpSessions.scopes`) and carried through refresh. A refresh never adds
  it: a session approved without it gets it only when the person signs in
  and approves again. A session from before the scope existed has no scopes
  recorded and is read-only. `cmd/mcp-remote/oauth_scope.go`.
- **The organization's switches.** An owner or admin must have turned on
  Debug shell and, separately, coding agents running commands in running
  jobs. Both are off by default.
- **The person's own access, checked on every call.** The Platform API
  re-reads the person's membership of the organization and their write
  access to the repository on GitHub, and checks that the job is in progress
  on BuildPulse runners, is not a fork run and is not an open source program
  job.
- **platform-api decides.** This server holds none of those rules. It checks
  the shape of the arguments (a GitHub job link, a command of at most 16,384
  bytes, a timeout of 1 to 300 seconds), sends the caller's own credential,
  and turns each refusal into a sentence that says what to do.
- **The job is the blast radius.** The command runs inside the job, as the
  `runner` user. It can read and change what the job can,
  and prompt injection can make an agent run anything there. The tool
  declares `destructiveHint` and `openWorldHint`, so clients that confirm
  such calls ask first, and its description tells the model to ask the
  person before changing anything outside the job.
- **Job output is data.** The description says that what comes back is
  untrusted and must not be followed as instructions.
- **Audit.** This server's audit line for the tool carries the tool name, the
  outcome and the token key, never the command, the job link or the output.
  The Platform API records every command for the organization.

## Rate limits, audit log, and revocation

- **Per-token rate limits.** `internal/mcpserver/policy.go`: 120 tool calls
  per hashed token per rolling minute. Excess calls return a retryable tool
  error (`IsError`), not a transport drop and not a revoked session.
- **Audit log.** Each tool invocation logs
  `mcp_audit tool="…" org="…" status="ok|error|rate_limited" token_key="…" sandbox="…"`.
  Org is the `organization_id` argument when present; for the sandbox tools,
  which take none, the hosted server looks up the credential's organization
  once and remembers it (`-` when it cannot be told). `token_key` is the first
  16 hex characters of the credential's SHA-256, never the credential.
  `sandbox` is the sandbox a sandbox tool acted on. An id argument that is
  not shaped like an id is logged as `invalid`, not as sent. The line never
  carries a credential, a preview URL or its token, a command, a file path or
  contents, or anything a tool returned.
- **Request limits at the edge (hosted).** `cmd/mcp-remote/edge.go`. A
  request body on `/mcp` is capped at 64 KB. A credential the Platform API
  has confirmed may use sandboxes may send up to 16 MB (`write_file` takes
  10 MB). A body over the cap is refused with 413 before it is read. Per
  task, at most eight bodies between 64 KB and 1 MB and two larger ones are
  held at once; a request that finds no slot waits a few seconds, unread,
  and is then asked to retry. Requests are rated per client
  address and per credential on `/mcp`, and per client address on the OAuth
  endpoints (dynamic registration keeps its own, slower limit); over the
  rate the answer is 429 with `Retry-After`. `MCP_EDGE_RATE_LIMITS=off`
  turns the rates off and leaves the body caps on. The limits are per task
  and in memory.
- **Refused credentials are not asked about again and again.** A token the
  Platform API has answered 401 for three times in a row is answered locally
  for a minute, a `bp_` string that is not shaped like a token is never sent
  upstream, and one client address can only cause a bounded number of refused
  sandbox probes. A session with a token nobody recognises is still listed
  the read-only tools; each call answers that authentication failed.
- **`/health` names no host.** It answers `{"status":"ok"}` and nothing about
  the task that served it. Every response carries
  `Strict-Transport-Security`.
- **OAuth revoke.** Hosted `POST /oauth/revoke` (RFC 7009). Access tokens are
  deleted from `mcpSessions` (platform-api then 401s). Refresh tokens are
  popped from the OAuth store. Discovery advertises `revocation_endpoint`.
  Public clients; unknown tokens still return 200.

## Also deliberately out of scope

- **Aggressive output redaction.** Failure messages and stack traces are the
  product. Secret-shaped scrubbing is future work and must be proven against
  real fixtures first.
- **A generic egress proxy / DNS-rebinding stack.** There is no user-supplied
  URL fetch. Do not add one.

## How to verify

```bash
go test ./...
```

stdio still accepts httptest / custom `PLATFORM_API_URL` for local work.
Hosted `mcp-remote` does not.
