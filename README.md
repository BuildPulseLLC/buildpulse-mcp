<a href="https://buildpulse.io"><img src=".github/banner.svg" alt="buildpulse-mcp, by BuildPulse" width="100%"></a>

<a href="https://buildpulse.io/mcp?ref=github-badge"><img src=".github/runs-on-buildpulse-compact.svg" alt="Runs on BuildPulse" height="28"></a>

> Agent sandboxes, CI runners and test analytics for AI agents, from
> [BuildPulse](https://buildpulse.io). Your agent can create a private
> Linux sandbox, run commands in it, move files, snapshot it and open a
> preview URL to a port. It can also read your CI runner usage and cost,
> and your flaky tests, CI failures and coverage. Works in Claude Code,
> Cursor, ChatGPT, Claude.ai, Cline, Windsurf, Continue, Zed, VS Code
> Copilot, and any other MCP client.

A sandbox is a microVM with 1 to 32 vCPU (2 GiB of memory per vCPU) and a
32 GiB disk, built from the same image as BuildPulse CI runners. It costs
$0.0013 per vCPU-minute ($0.0026 a minute for the default 2 vCPU), billed
per second, and a paused sandbox costs nothing. Every
sandbox the MCP server creates is deleted after 60 minutes and paused at
$0.25 of spend unless the agent asks for more. The sandbox tools need an
API token with the `sandbox:write` scope; see
[Agent sandbox tools](#agent-sandbox-tools).

BuildPulse runners finish jobs about twice as fast at half the cost of
the provider's hosted runners ($0.004 a minute on x64 2 vCPU). Every
organization gets 3,000 free minutes a month, no card required, and Test
Intelligence (flaky-test detection, coverage, CI metrics) is included
with every minute. An organization that has not activated runners can be
pointed at `https://buildpulse.io/organizations/{orgId}/runners/setup`;
the `estimate_runner_savings` prompt works out what they would save.

[![npm version](https://img.shields.io/npm/v/@buildpulse/mcp.svg)](https://www.npmjs.com/package/@buildpulse/mcp)
[![npm downloads](https://img.shields.io/npm/dm/@buildpulse/mcp.svg)](https://www.npmjs.com/package/@buildpulse/mcp)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.BuildPulseLLC%2Fbuildpulse--mcp-3e82f7)](https://registry.modelcontextprotocol.io/v0/servers?search=buildpulse)
[![BuildPulseLLC/buildpulse-mcp MCP server](https://glama.ai/mcp/servers/BuildPulseLLC/buildpulse-mcp/badges/score.svg)](https://glama.ai/mcp/servers/BuildPulseLLC/buildpulse-mcp)
[![Install on Smithery](https://img.shields.io/badge/Install-Smithery-blueviolet)](https://smithery.ai)
[![Docs](https://img.shields.io/badge/Docs-platform.buildpulse.io%2Fdocs%2Fmcp-3e82f7)](https://platform.buildpulse.io/docs/mcp)

## Quickstart

**Hosted (recommended)** — nothing to install, no API token. Your client
opens a browser and you sign in with your BuildPulse account (Google,
GitHub, Bitbucket, Apple, or email):

```bash
claude mcp add --transport http buildpulse https://mcp.buildpulse.io/mcp
```

Claude.ai, ChatGPT, Cursor, VS Code: add `https://mcp.buildpulse.io/mcp`
as an HTTP/remote MCP server and complete the sign-in when prompted.

**Local stdio** — for clients that only spawn a process, or for scripts
and CI where a browser sign-in is not possible. This path needs an API
token:

```bash
BUILDPULSE_TOKEN=bp_... npx -y @buildpulse/mcp
```

See [Authentication](#authentication) for where tokens come from and
when you need one. Hosted sign-in gives the read-only tools; the
sandbox tools need an API token with the `sandbox:write` scope, over
stdio or as a Bearer header on the hosted URL.

## Try asking

- "Clone this repo into a sandbox and run its test suite."
- "Start the dev server in a sandbox and give me a preview URL."
- "Snapshot the sandbox once dependencies are installed, so the next run starts from there."
- "Are we on BuildPulse runners yet? What would they save us?"
- "What did our runners cost last month, and how does that compare to our CI provider's own list price?"
- "Which BuildPulse runner labels can I use in this workflow?"
- "Why is CI red on `web-client`? Show me the failing tests from the last run."
- "Which tests in `platform-api` have been flakiest this week, and where do they fail?"
- "How well tested is `agents`? Give me flakiness and coverage."
- "Which tests failed in more than one of the last 10 runs of `api`?"
- "Triage the flaky tests in `frontend` and tell me which to quarantine first."

## Install

```bash
npx -y @buildpulse/mcp
```

Or pin globally:

```bash
npm install -g @buildpulse/mcp
```

The package downloads the matching native binary for your platform on
first install. Supported platforms: macOS arm64/x64, Linux arm64/x64,
Windows x64.

## Authentication

There are two ways to authenticate, and most people only need the first.

| | How you sign in | Needs an API token? | Use it for |
|---|---|---|---|
| **Hosted SSO** (`https://mcp.buildpulse.io/mcp`) | OAuth 2.1: your client opens the BuildPulse login (Google, GitHub, Bitbucket, Apple, or email) and stores a session for you | **No** | Claude Code, Claude.ai, ChatGPT, Cursor, VS Code, and any client that supports remote MCP servers with OAuth |
| **API token** | `BUILDPULSE_TOKEN=bp_...` for stdio, or an `Authorization: Bearer bp_...` header against the hosted URL | Yes | Local `npx` stdio, clients without OAuth support, scripts and CI |

Get a token at <https://buildpulse.io> → Organization Settings → API
Tokens. Tokens look like `bp_<64 hex chars>`; the older 40-character
hex tokens still work. A token grants access to the same organizations
your account does.

### Single sign-on (organizations that require SSO)

When a BuildPulse organization turns on **Require SSO** for an email domain, people on that domain can only sign in through their company identity provider. The hosted login handles that so they are not sent to a password form that can never work:

1. `/oauth/authorize` first shows a one-field page asking for your work email (clients that send OIDC `login_hint` with an email skip the page). **Use another sign-in method** skips the lookup and goes to the BuildPulse login as before (Google, GitHub, Bitbucket, Apple, password).
2. The email's domain is looked up the way the web app's "Sign in with SSO" box does it: a verified domain of an ACTIVE SSO connection (`verifiedDomains` then `ssoConnections`). Only when the domain **requires** SSO is the browser sent to that organization's identity provider. Every other case (unknown domain, SSO available but not required, a lookup error, rate limit) takes the old path unchanged, so people who do not use SSO see one extra step and nothing else.
3. The SSO leg signs in through the **web app Cognito client** (public, PKCE), because the per-organization `sso-` providers are only listed on that client and it has no hosted password form. Tokens, refresh and consent work as before (the refresh uses the same client that signed you in).
4. If Cognito refuses the sign-in (for example `SSO_REQUIRED`, because the account is on an SSO-required domain but signed in another way), the client gets `error=access_denied` with a fixed message instead of a raw Cognito error.

The lookup is rate limited per client address and answers only "SSO" or "not SSO" (the redirect itself); it reveals no more than the web app's SSO box. The lookup is not the security boundary: the Cognito pre-token-generation Lambda refuses password and social sign-ins for enforced users whatever this server does.

Settings (hosted server): `COGNITO_SSO_CLIENT_ID` (the web app client id; empty turns the step off) and `MCP_SSO_LOGIN=off` (kill switch). Terraform: `.infra` variable `sso_login` (per environment, `on` in development, `off` in production until the environment repo's web client lists `https://mcp.buildpulse.io/oauth/callback`).

Known limit: the MCP app client still lists Cognito's own sign-in form (`COGNITO`), because people who sign in to MCP with an email and password have no other way in. The Cognito Lambda does not trust that client for people on an SSO-required domain, so for them "Use another sign-in method" ends in `access_denied` (`SSO_REQUIRED`) even with the right password; typing their email and continuing with SSO is the path that works, including for accounts that also have a password.

## Configure

Hosted snippets sign you in via SSO. Stdio snippets need
`BUILDPULSE_TOKEN`; replace `bp_...` with your token.

### Claude Code

Hosted (SSO, no token):

```bash
claude mcp add --transport http buildpulse https://mcp.buildpulse.io/mcp
```

Stdio (token):

```bash
claude mcp add buildpulse -e BUILDPULSE_TOKEN=bp_... -- npx -y @buildpulse/mcp
```

### Claude Desktop

`~/Library/Application Support/Claude/claude_desktop_config.json`
(macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "buildpulse": {
      "command": "npx",
      "args": ["-y", "@buildpulse/mcp"],
      "env": { "BUILDPULSE_TOKEN": "bp_..." }
    }
  }
}
```

### Cursor

`.cursor/mcp.json` (per-project) or `~/.cursor/mcp.json` (global).
Hosted with SSO (Cursor prompts you to sign in the first time):

```json
{
  "mcpServers": {
    "buildpulse": {
      "url": "https://mcp.buildpulse.io/mcp"
    }
  }
}
```

To use a token instead of signing in, add
`"headers": { "Authorization": "Bearer bp_..." }`. For stdio, use the
`command` / `args` / `env` shape from the Claude Desktop snippet.

### VS Code (GitHub Copilot agent mode)

`.vscode/mcp.json`. Hosted with SSO (VS Code opens the sign-in when
the server first starts):

```json
{
  "servers": {
    "buildpulse": {
      "type": "http",
      "url": "https://mcp.buildpulse.io/mcp"
    }
  }
}
```

To use a token instead, add `"headers": { "Authorization": "Bearer bp_..." }`.
For stdio, use `"type": "stdio"` with the `command` / `args` / `env`
fields from the Claude Desktop snippet.

### Windsurf

`~/.codeium/windsurf/mcp_config.json` — same `mcpServers` block as
Claude Desktop.

### Cline

Cline → MCP Servers → Configure → paste the same `mcpServers` block into
`cline_mcp_settings.json`.

### ChatGPT

ChatGPT → Settings → Connectors → Create → URL
`https://mcp.buildpulse.io/mcp`. ChatGPT completes the SSO sign-in;
no token to paste.

### Claude.ai

Settings → Connectors → Add custom connector → URL
`https://mcp.buildpulse.io/mcp`. Sign in when prompted; no token.

### Other clients

Continue, Zed, and anything else MCP-aware takes the same
`command` / `args` / `env` fields. See the
[install hub](https://platform.buildpulse.io/docs/mcp) for copy-paste
snippets per client.

## Organizations (multi-tenant)

Your BuildPulse token may grant access to more than one organization.
Every repo-scoped tool takes an optional `organization_id` argument (the
org's `id` UUID, discoverable via `list_my_organizations`):

- **Single-org tokens** — omit `organization_id`. It auto-defaults to your
  one organization. Nothing changes; you never need to think about orgs.
- **Multi-org sessions** (`list_my_organizations` returns 2+ orgs) — you
  **must** pass `organization_id` on every org- or repo-scoped call
  (`get_runner_status`, `get_runner_usage`, `get_runner_configs`,
  `check_ubuntu_26_readiness`, `list_repositories`, `find_flaky_tests`, `get_test_history`,
  `list_recent_submissions`, `get_submission_test_results`,
  `get_recent_failures`, `get_repo_flakiness`, `get_repo_coverage`). The
  org is **not** auto-selected — omitting it returns an error that lists
  every accessible organization and its UUID, so the agent can pick the
  right one and retry. Call `list_my_organizations` first to enumerate
  them.

This avoids silently querying the wrong (often empty) organization and
getting confusingly empty results.

## Tools

| Tool | Purpose |
|------|---------|
| `get_runner_status` | Whether the organization has activated BuildPulse runners, its billing mode, and when it has not, `how_to_start` (3,000 free minutes a month) with the setup URL. |
| `get_runner_usage` | Runner jobs, billable minutes, cost before and after free minutes, p50/p90 job duration, queue wait, and the same minutes at each CI provider's own list price (GitHub larger runner, CircleCI resource class, Semaphore machine type, minute for minute) with `hosted_list_price_usd` and `savings_percent`, per size and provider; `days` 1-90 (default 30). The `pricing` block carries `rate_card` (GitHub Actions) and `vendor_rate_card` (CircleCI, Semaphore, with Semaphore's self-hosted fee). |
| `get_runner_configs` | The runner sizes and `runs-on` labels (or CircleCI resource class / Semaphore agent type) the organization has configured. |
| `check_ubuntu_26_readiness` | Which GitHub Actions jobs move from Ubuntu 24.04 to 26.04 when `bp-ubuntu-latest-*` does (2027-01-12), each red, yellow or green, with the file, line and a one-line fix per finding. Optional `repository` and `ref` re-check one repository at a branch. Read-only. |
| `open_ubuntu_26_fix_pr` | The readiness fixes as one pull request in one repository: preview first (diff, per-job actions, `fingerprint`, nothing written), opened only with `confirm: true` and that fingerprint. Writes a branch and a pull request through the GitHub App, never the base branch. See below. |
| `list_my_organizations` | Enumerate the organizations this token can access; get the `id` (UUID) to pass as `organization_id`. |
| `list_repositories` | List repositories in an organization. |
| `find_flaky_tests` | Search a repository's flaky test inventory; filter by tags, recency, free-text. |
| `get_test_history` | Recent disruption events for a specific test. |
| `list_recent_submissions` | Recent test-result submissions (CI runs) for a repository. |
| `get_submission_test_results` | Per-test results for one submission (one CI run). |
| `get_recent_failures` | Tests that failed across the most recent submissions, aggregated by test identity. |
| `get_repo_flakiness` | Current flakiness % over the last 14 days. `-1` means no recent results. |
| `get_repo_coverage` | Current coverage % from the latest uploaded report. `-1` means no report. |

Runner tools are organization-scoped (no repository argument). Every
org- or repo-scoped tool accepts an `organization_id` argument, required
for multi-org sessions and optional (auto-defaulted) for single-org
tokens. See [Organizations](#organizations-multi-tenant) above.

Every output that names a test or repo includes a `web_url` deep-link
back to the BuildPulse web app — the same polish Sentry / Atlassian
use in their MCP responses.

### `open_ubuntu_26_fix_pr` (writes a pull request)

The fixes `check_ubuntu_26_readiness` finds, as one pull request in one
repository: setup-python/node/java pinned to the 24.04 version before the first
step that needs it, apt packages renamed, and, by default, the fixed jobs run on
`bp-ubuntu-26-*` in the pull request so its checks prove them on Ubuntu 26.04.
It is the only tool here that writes to a customer repository, so:

- It takes two calls. Without `confirm` it returns the diff, what happens to
  each job, what it will not change and a `fingerprint`, and writes nothing.
  `confirm: true` with that fingerprint opens the pull request, and only if a
  fresh plan is identical.
- It only ever creates the branch `buildpulse/ubuntu-26-04` and a pull request,
  opened by the BuildPulse GitHub App. It never commits to the base branch.
- If the App lacks the `workflows` permission in that GitHub organization, it
  says so with the settings URL where an owner approves it.
- Listed by the stdio server unless `BUILDPULSE_UBUNTU26_FIX_TOOL=off`; the
  hosted server lists it only with `MCP_UBUNTU26_FIX_TOOL=on`.

### Agent sandbox tools

These tools cost money, so they are offered only to a session that was
given them on purpose, in an organization that has BuildPulse agent
sandboxes:

- a `bp_` API token that carries the `sandbox:write` scope, or
- an OAuth session (a chat connector on the hosted server) whose user chose
  "Allow sandboxes, charged to <organization>" on the consent screen. The
  choice is shown only to an owner or admin of an organization, the default
  is read access only, and the session can use sandboxes in the chosen
  organization and no other. To change the organization, or to take the
  access away, disconnect BuildPulse in the client and connect it again.

Every other session gets the thirteen read-only tools above and nothing else.
A sandbox is a private Linux
microVM from the BuildPulse CI runner image, billed per second at $0.0013
per vCPU-minute. A paused sandbox is not billed.

| Size | vCPU | Memory | Per minute | Per hour |
|------|------|--------|------------|----------|
| `x64-1x` | 1 | 2 GiB | $0.0013 | $0.078 |
| `x64-2x` (default) | 2 | 4 GiB | $0.0026 | $0.156 |
| `x64-4x` | 4 | 8 GiB | $0.0052 | $0.312 |
| `x64-8x` | 8 | 16 GiB | $0.0104 | $0.624 |
| `x64-16x` | 16 | 32 GiB | $0.0208 | $1.248 |
| `x64-32x` | 32 | 64 GiB | $0.0416 | $2.496 |

Every size has a 32 GiB disk. If `create_sandbox` gets no `size`, the
sandbox is `x64-2x`. Some regions offer fewer sizes, because a region only
runs the sizes that fit on its machines. `list_sandbox_sizes` shows what a
region offers.

Every sandbox the MCP server creates has three limits, so an agent left
running can never run up a surprise bill:

- **A lifetime.** The sandbox is deleted 60 minutes after it is created,
  unless `timeout_minutes` says otherwise (up to 24 hours).
- **An idle pause.** After 15 minutes with no activity, it pauses itself.
- **A spend cap.** This is the most the sandbox can cost before it pauses:
  $0.25 unless `max_cost_usd` sets another amount ($0.01 to $25).

Bigger sizes spend the cap faster. $0.25 lasts about 96 minutes on `x64-2x`,
but only about 6 minutes on `x64-32x`. For longer work on a big size, have
the agent set a higher `max_cost_usd`.

#### Network egress

`create_sandbox` can limit what the sandbox reaches with `network`. The
policy is set once, at create, and a snapshot does not keep it. The result
reports the policy the API applied.

| `network` | What the sandbox can reach |
|-----------|----------------------------|
| `full` | The default. The internet. |
| `none` | No outbound connections at all, not even DNS. |
| `allowlist` | Only what `allowed_hosts` lists: up to 64 entries. |

Entries are host names (exact: `pypi.org` does not cover
`files.pythonhosted.org`), `*.domain` for every name under a domain (not
the domain itself), IPv4 addresses and CIDRs, with no scheme, port or path.
An allowlist works by name. DNS answers a listed name and opens its
addresses. Every other name is not found, and a connection anywhere else is
refused at once.

Package managers often fetch from more than one host. npm needs
`registry.npmjs.org`. pip needs `pypi.org` for the index and
`files.pythonhosted.org` for the packages: `pypi.org` alone is not enough.

```json
{ "network": "allowlist", "allowed_hosts": ["github.com", "registry.npmjs.org"] }
```

```json
{ "network": "allowlist", "allowed_hosts": ["github.com", "pypi.org", "files.pythonhosted.org"] }
```

| Tool | Purpose |
|------|---------|
| `create_sandbox` | Create a sandbox. Optional `name`, `size` (`x64-1x` to `x64-32x`, default `x64-2x`), `timeout_minutes`, `max_cost_usd`, `region` (see `list_sandbox_regions`), `snapshot_id` (start from a snapshot, in the snapshot's region), `volumes` (up to 4 persistent volumes, each `{volume, mount_path}`), `network` (`full` by default, `none`, or `allowlist`) and `allowed_hosts` (with `allowlist`: up to 64 host names, `*.domain` wildcards, IPv4 addresses or CIDRs). See [Network egress](#network-egress). |
| `list_sandbox_sizes` | The sizes a region offers, with vCPUs, memory, disk and price. Optional `region`. |
| `run_command` | Run a shell command and get its exit code, stdout and stderr. A command longer than 2 minutes comes back `running` with a `command_id`. `background` true returns the `command_id` at once and leaves the command running (a dev server, a watcher). |
| `get_command_result` | Wait for a running command and return its result. |
| `get_command_output` | Read what a running command has written since the last call. Pass the returned `cursor` as `after`; `wait_seconds` (0 to 25, default 10) waits for new output. `done` says when it has finished. |
| `kill_command` | Send `signal` (`KILL` by default, or `TERM`, `INT`, `HUP`, `QUIT`, `USR1`, `USR2`) to a command and every process it started. |
| `list_processes` | The commands running in a sandbox; `all` true adds the ones that finished in the last 24 hours. |
| `restart_sandbox` | Boot a ready sandbox again from its own disk: files are kept, memory and processes are not. |
| `write_file`, `read_file` | Move a file in or out of a sandbox (text, or base64 for binary data). |
| `list_sandboxes` | The organization's sandboxes in every region, with state, cost so far, spend cap and why a paused one was paused. |
| `pause_sandbox`, `resume_sandbox`, `delete_sandbox` | Pause keeps memory and disk and stops billing. A sandbox that paused at its spend cap needs a higher `max_cost_usd` to resume. Delete removes it for good. |
| `list_sandbox_regions` | The regions a sandbox can run in and the organization's default. |
| `create_snapshot` | Snapshot a ready or paused sandbox. `memory` true (default) keeps disk and memory, so processes resume; `memory` false keeps the disk only and sandboxes boot fresh from it. Optional `name` and `ttl_hours`. |
| `list_snapshots`, `get_snapshot`, `delete_snapshot` | List snapshots with the organization's limits, read one (waits while it is still being written), delete one. |
| `create_volume` | Create a volume: a persistent disk that outlives its sandbox, so a later sandbox in the same region can mount it and find the files. `name`, optional `size_gb` (default 10, at most 20) and `region`. One sandbox at a time can mount a volume. Its data is stored when the sandbox is paused or deleted, and every 5 minutes while it runs. Up to 10 volumes and 50 GiB per organization. |
| `list_volumes`, `get_volume`, `delete_volume` | List volumes with the organization's limits, read one by id or name, delete one and its files (refused while a sandbox has it mounted). |
| `create_preview_url` | An HTTPS URL to a port inside a sandbox, for HTTP and WebSocket. Signed by default; `public` true opens the port to anyone who has the URL. Optional `ttl_minutes`. |
| `list_preview_urls`, `revoke_preview_url` | The live URLs of a sandbox, and revoking one or every URL on a port. |

### `run_in_job` (off by default)

`run_in_job` runs one shell command inside a CI job that is running on
BuildPulse runners and returns its exit code, stdout and stderr, so an agent
can look at a job while it runs. It is not one of the thirteen tools above and
it is off by default. It works only when all of this is true:

1. An organization owner or admin has turned it on. In the BuildPulse
   organization settings, Debug shell is on, and so is "Let coding agents run
   commands in running jobs through the BuildPulse MCP server".
2. The person signed in to the hosted server with OAuth and approved the
   permission "Run commands inside your running CI jobs, as you". A
   connection made before that permission existed does not have it:
   disconnect the server and connect it again.
3. The person has write access to the job's repository on GitHub, and the
   job is in progress on BuildPulse runners.

The command runs as that person, never as an organization. API tokens
(`bp_` and legacy) cannot use the tool, and the stdio server does not have
it. Every command is recorded for the organization. See the
[Debug shell docs](https://buildpulse.io/docs/runners/debug-shell).

| Tool | Purpose |
|------|---------|
| `run_in_job` | Run a shell command in a running job. `job_url` is the GitHub link of the job, `command` the command (run with bash as the `runner` user in the job's working directory), `timeout_seconds` optional (1 to 300, default 60). Returns `exit_code`, `stdout`, `stderr`, `truncated` and `timed_out`. stdout and stderr are each capped at 24,000 characters. Step environment variables (`GITHUB_*`) are not set. |

When the call is refused, the tool says why and what to do about it (for
example, that an owner has to turn the setting on, or that the server has to
be connected again to approve the permission).

## Prompts

The server also ships five guided prompts (slash-pickable in clients
that support them):

- `/estimate_runner_savings`: fetches runner status; with no tenant, estimates CI minutes from recent runs and prices them at BuildPulse versus the CI provider's own list rate, minute for minute with no speed factor (every price read from the API's `pricing` block), then points at the setup URL; with a tenant, summarises the last 30 days of usage and savings.
- `/triage_flaky_tests`
- `/ci_health_check`
- `/explain_test_failure`
- `/whats_red`

## Two transports

| Transport | Binary | Where it goes |
|---|---|---|
| **stdio** | [`cmd/mcp`](./cmd/mcp) | npm → `npx -y @buildpulse/mcp` |
| **Streamable HTTP** | [`cmd/mcp-remote`](./cmd/mcp-remote) | hosted at `https://mcp.buildpulse.io/mcp` |

Same tool surface; same prompts; same resources. Pick whichever your
client supports. The stdio path is universal; the hosted variant is
the path to Claude.ai web and ChatGPT, and authenticates with OAuth 2.1
SSO by default (PKCE + dynamic client registration; discovery at
`/.well-known/oauth-authorization-server`) or a Bearer API token. The hosted
server also publishes a landing page, `robots.txt`, `sitemap.xml`, and
[`llms.txt`](https://mcp.buildpulse.io/llms.txt) on the bare host.

## Resources

The server exposes two MCP resource templates so agents can pull
state into context without a tool call:

- `buildpulse://repos/{repo}/flaky-tests`
- `buildpulse://repos/{owner}/{name}/submissions`

## Environment variables

| Variable | Required | Default |
|---|---|---|
| `BUILDPULSE_TOKEN` | stdio only (hosted uses SSO) | — |
| `PLATFORM_API_URL` | no | `https://platform.buildpulse.io` |
| `BUILDPULSE_SANDBOX_TOOLS` | no | unset. `off` never offers the [agent sandbox tools](#agent-sandbox-tools) (stdio). |
| `BUILDPULSE_UBUNTU26_FIX_TOOL` | no | unset. `off` never offers [`open_ubuntu_26_fix_pr`](#open_ubuntu_26_fix_pr-writes-a-pull-request) (stdio). |
| `MCP_SANDBOX_TOOLS` | no | unset. `off` never offers the agent sandbox tools (hosted server). |
| `MCP_SANDBOX_TOOLS_OAUTH` | no | unset. `true` offers the sandbox choice on the consent screen to OAuth sessions from general MCP clients (hosted server). |
| `MCP_SANDBOX_TOOLS_CHATGPT` | no | unset. `true` offers the same choice to OAuth sessions from ChatGPT (hosted server). Unset, ChatGPT sessions keep the thirteen read-only tools whatever the switch above says. |
| `MCP_JOB_EXEC_TOOL` | no | unset. `on` offers [`run_in_job`](#run_in_job-off-by-default) to OAuth sessions and makes the OAuth issuer advertise and grant the `buildpulse.jobs.exec` scope (hosted server). Unset, neither the tool nor the scope exists. |
| `COGNITO_SSO_CLIENT_ID` | no | unset. The web app's Cognito client id; set, `/oauth/authorize` asks for an email first and sends SSO-required domains to their identity provider ([Single sign-on](#single-sign-on-organizations-that-require-sso)). Hosted server. |
| `MCP_SSO_LOGIN` | no | unset. `off` skips that email step even when the client id is set. Hosted server. |
| `MCP_UBUNTU26_FIX_TOOL` | no | unset. `on` offers [`open_ubuntu_26_fix_pr`](#open_ubuntu_26_fix_pr-writes-a-pull-request) on the hosted server. |

The **hosted** server (`mcp-remote`) will refuse to start unless
`PLATFORM_API_URL` is production or development Platform API. Local stdio
(`npx @buildpulse/mcp`) is unchanged. See [SECURITY.md](./SECURITY.md) for
the threat model, tenant isolation, P1 rate limits (120 tool calls / token /
minute), the tool audit log, RFC 7009 `/oauth/revoke`, and what we
deliberately do not gate (HITL on reads, hiding tools, killing multi-step
triage).

## Build from source

```bash
git clone https://github.com/BuildPulseLLC/buildpulse-mcp
cd buildpulse-mcp
go build -o ./bin/buildpulse-mcp ./cmd/mcp
go build -o ./bin/buildpulse-mcp-remote ./cmd/mcp-remote
```

Requires Go 1.26+ (see `go.mod`).

## Run tests

```bash
go test -race ./...
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the development workflow
and [CHANGELOG.md](./CHANGELOG.md) for release history.

## License

MIT — see [LICENSE](./LICENSE).

## Related

- [BuildPulse Platform API](https://platform.buildpulse.io/docs) — the underlying public REST API
- [@buildpulse/mcp on npm](https://www.npmjs.com/package/@buildpulse/mcp)
- [Distribution strategy](./DISTRIBUTION.md) — Claude, OpenAI, Smithery, Cursor publishing details
- [`/docs/mcp`](https://platform.buildpulse.io/docs/mcp) — branded install hub with copy buttons
- [MCP Registry listing](https://registry.modelcontextprotocol.io/v0/servers?search=buildpulse) — `io.github.BuildPulseLLC/buildpulse-mcp`
