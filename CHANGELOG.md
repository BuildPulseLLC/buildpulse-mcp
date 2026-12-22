# Changelog

All notable changes to the BuildPulse MCP server. Versions are the
`mcp-vX.Y.Z` git tags; the npm package `@buildpulse/mcp` and the MCP
Registry entry carry the same number.

## Unreleased

- Hosted server: ChatGPT sessions are served the pinned ChatGPT surface,
  `internal/mcpserver/chatgpt_surface.json`. This is the 12 tools and the
  server instructions OpenAI reviewed for the ChatGPT plugin 1.0.0, whatever
  the tool switches say. Other clients are unchanged. How to ship a new
  ChatGPT version: `docs/chatgpt-plugin.md`.
- Sandbox volumes: `create_volume`,
  `list_volumes`, `get_volume` and `delete_volume`. A volume is a persistent
  disk that outlives its sandbox and can be mounted by a later sandbox in
  the same region, one sandbox at a time. Its data is stored when the
  sandbox is paused or deleted, and every 5 minutes while it runs. Limits:
  10 volumes and 50 GiB per organization, 10 GiB by default and 20 GiB at
  most per volume, 4 volumes per sandbox. `get_volume` and `delete_volume`
  take the volume's id or its name; `delete_volume` declares
  `destructiveHint`.
- `create_sandbox` takes `volumes`, a list of up to 4 `{volume, mount_path}`
  entries, and the sandbox answer lists what is mounted where. A sandbox
  runs in its volumes' region.
- A snapshot with memory of a sandbox that has a volume mounted is refused;
  the error says to use `memory` false, which does not include the volume.
- Hosted login: SSO-required domains. `/oauth/authorize` asks for a work email
  first (or takes `login_hint`) and sends a domain that requires SSO straight
  to its identity provider through the web app Cognito client (public, PKCE);
  everything else, and "Use another sign-in method", is the login as before.
  A Cognito trigger refusal now comes back to the client as `access_denied`.
  Off until `COGNITO_SSO_CLIENT_ID` is set (Terraform `sso_login`, development
  on, production off).

## mcp-v0.4.0 (2026-12-14)

- `open_ubuntu_26_fix_pr`: the `check_ubuntu_26_readiness` fixes as one pull
  request in one repository. Preview first (diff, per-job actions, fingerprint,
  nothing written); opened only with `confirm: true` and that fingerprint, as
  the branch `buildpulse/ubuntu-26-04` by the GitHub App. Stdio lists it unless
  `BUILDPULSE_UBUNTU26_FIX_TOOL=off`; hosted only with `MCP_UBUNTU26_FIX_TOOL=on`.
- `check_ubuntu_26_readiness`: on 2027-01-12 the `bp-ubuntu-latest-*` runner
  labels move from Ubuntu 24.04 to 26.04. The tool reports which GitHub
  Actions jobs move and what in each is likely to break (red, yellow or
  green), with the file, line and a one-line fix per finding, from
  platform-api `GET /api/v1/runners/ubuntu-26-readiness`. Read-only.
- Sandbox sizes: `create_sandbox` takes `size`, one of `x64-1x`, `x64-2x`
  (the default), `x64-4x`, `x64-8x`, `x64-16x` or `x64-32x` (1 to 32 vCPU,
  2 GiB of memory per vCPU, 20 GiB disk), at $0.0013 per vCPU-minute. The
  description lists each size's price and says how long the default spend
  cap lasts on the largest one. New `list_sandbox_sizes` (optional `region`)
  lists the sizes a region offers with their prices.
- Background commands: `run_command` takes `background: true`, which starts
  the command and returns its `command_id` at once. A background command has
  no time limit unless `timeout_seconds` is set (at most 86400).
- New `get_command_output` reads a command's output while it runs. It takes
  a `cursor` from the previous answer as `after` and waits up to
  `wait_seconds` (0 to 25, default 10) for new output, returning as soon as
  some arrives. It reads the Platform API's output stream for that long and
  closes it, so each call is a plain request and response. The answer says
  `done` with the exit code once the command has finished, and `more` when
  it stopped at the 64 KB per-call limit.
- New `kill_command` (signal `KILL` by default, or `TERM`, `INT`, `HUP`,
  `QUIT`, `USR1`, `USR2`), `list_processes` (running commands; `all` adds
  the ones that finished in the last 24 hours) and `restart_sandbox` (boots
  a ready sandbox again from its disk; files are kept, processes are not).
  `kill_command` and `restart_sandbox` declare `destructiveHint`.
- Errors for an unknown size, a size a region does not offer, an unknown
  signal, and a sandbox too old for background commands say what to do next.
- Needs the Platform API's sandbox sizes, background exec, command list,
  output stream, kill and restart routes.

- Agent sandbox tools for OAuth sessions (hosted server). The consent screen
  gains an optional choice, shown only to an owner or admin: "No sandboxes.
  Read access only." (the default) or "Allow sandboxes, charged to
  <organization>". It says that sandboxes cost money and states the caps. A
  session whose user made the choice is offered the sandbox tools for that
  one organization; every other session keeps the twelve read-only tools.
  One switch per client surface: `MCP_SANDBOX_TOOLS_OAUTH=true` for general
  MCP clients, `MCP_SANDBOX_TOOLS_CHATGPT=true` for ChatGPT, which stays
  read-only until it is set.
- Sandbox tool hints: `create_sandbox` and `resume_sandbox` say in their
  title and first words that they cost money and carry
  `_meta["io.buildpulse/billing"]`; `run_command` and `write_file` now declare
  `destructiveHint` (they can remove or replace files inside the sandbox).
- Sandbox errors about the organization's account (no payment card, a failed
  payment, billing not set up) now say what a person does next and that
  nothing was charged.

## mcp-v0.3.0 (2026-12-14)

- README, npm description, `server.json`, `smithery.yaml`, the hosted
  landing page and `llms.txt` lead with agent sandboxes. The MCP Registry
  description is now "Agent sandboxes, CI runners and test analytics for
  AI agents: run code, CI cost, flaky tests."
- Released stdio binaries report their real version in `serverInfo` and
  the User-Agent. Every earlier release said `0.0.0-dev`, because
  `release.yml` never set `mcpserver.Version`.
- Agent sandbox tools, offered only to a `bp_` API token with the
  `sandbox:write` scope in an organization that has BuildPulse agent
  sandboxes: `create_sandbox` (with `region` and `snapshot_id`),
  `run_command`, `get_command_result`, `write_file`, `read_file`,
  `list_sandboxes`, `pause_sandbox`, `resume_sandbox`, `delete_sandbox`,
  `list_sandbox_regions`, `create_snapshot` (with or without memory),
  `list_snapshots`, `get_snapshot`, `delete_snapshot`, `create_preview_url`,
  `list_preview_urls` and `revoke_preview_url`. Every sandbox created through
  the MCP server has a lifetime (default 60 minutes) and a spend cap
  (default $0.25). Every other session, including OAuth sessions, keeps the
  same twelve read-only tools. `MCP_SANDBOX_TOOLS=off` /
  `BUILDPULSE_SANDBOX_TOOLS=off` turns the sandbox tools off.
- `run_in_job`, off by default: runs one shell command inside a CI job that
  is running on BuildPulse runners and returns `exit_code`, `stdout`,
  `stderr`, `truncated` and `timed_out` (each output stream capped at 24,000
  characters; `timeout_seconds` 1 to 300, default 60). The command runs as
  the signed-in person, so the tool is offered to OAuth sessions only, never
  to an API token, and an organization owner or admin has to turn it on in
  the organization settings first. Refusals come back as one sentence saying
  what to do. Hosted server only, and only with `MCP_JOB_EXEC_TOOL=on`;
  unset, every tool list is unchanged. Needs platform-api's
  `POST /api/v1/runners/debug/exec`.
- OAuth: new scope `buildpulse.jobs.exec`, advertised and granted only with
  `MCP_JOB_EXEC_TOOL=on` and only when the client asks for it; the consent
  screen then says "Run commands inside your running CI jobs, as you". The
  scopes a session was approved with are stored on it as `scopes` and
  carried through refresh. A refresh never adds a scope.

## mcp-v0.2.1 (2026-11-22)

- `get_runner_usage` compares each job against its own CI provider's
  machine of the same vCPU count: GitHub larger runner, CircleCI Linux VM
  resource class, or Semaphore f1 machine type plus Semaphore's $0.0025/min
  self-hosted fee. CircleCI and Semaphore jobs used to be priced against
  GitHub, which understated CircleCI (X-large: 73%, shown as 27%) and
  overstated Semaphore (f1-standard-2: 13%). New fields:
  `hosted_list_price_usd`, `provider_fee_usd`, `compared_with` and
  `pricing.vendor_rate_card`. `github_list_price_usd` now covers GitHub
  Actions minutes only, and `pricing.speedup_vs_hosted` is gone.
- `estimate_runner_savings` prices the same minutes on both sides, with no
  speed-up divisor, and uses the CircleCI/Semaphore rate card for orgs on
  those CIs. Needs platform-api#141.
- Server instructions and tool titles and descriptions describe what the
  tools do without comparing BuildPulse to other products (a test rejects
  that wording). The comparison figures still come back in tool results.
- OAuth: for https redirect URIs the consent POST ends in a 200 page that
  navigates by meta refresh, so a web client that forwards its callback to
  a second origin is no longer blocked by the consent page's form-action.
- Plan-gate (402 `plan_limit_exceeded`, 403 `plan_required`) and rate-limit
  outcomes are now IsError results carrying only the explanation. They used
  to be success results with a zero-valued `structuredContent`, which
  clients that prefer structured output rendered as data (a 403 on
  `get_runner_status` read as `has_tenant: false`).

## mcp-v0.2.0 (2026-11-05)

- Runner tools: `get_runner_status`, `get_runner_usage` (1-90 days,
  default 30; totals and per-size breakdown with cost, free minutes,
  p50/p90 duration, queue wait and savings versus GitHub list price) and
  `get_runner_configs`, backed by platform-api `/api/v1/runners/*`.
- `estimate_runner_savings` prompt: status, then either a 30-day usage
  summary or an estimate from recent CI runs priced from the API's
  rate card, ending at the runner setup URL.
- Server instructions, README, npm description and keywords, MCP Registry
  manifest, Smithery manifest, hosted landing page and `llms.txt` now lead
  with runners and Test Intelligence.
- platform-api's `403 plan_required` (valid token, plan without API
  access) is rendered as a friendly tool result naming what unlocks it.

## mcp-v0.1.7 (previously listed as unreleased since `mcp-v0.1.6`)

- Hosted server serves a public landing page at `/`, plus `robots.txt`,
  `sitemap.xml`, and `llms.txt`; unknown paths still 404.
- Richer `get_repo_flakiness` / `get_repo_coverage` descriptions;
  `Annotations.Title` set on every tool.
- Per-token rate limit (120 tool calls / minute), `mcp_audit` log line
  per tool call, and RFC 7009 `POST /oauth/revoke` (#38).
- Argument validation (repo parts, ObjectIds, `limit` maximums) and
  egress pinning to the configured Platform API host (#37).
- `organization_id` is required for sessions with 2+ organizations
  instead of silently defaulting to the first one (#28).
- `find_flaky_tests` tracks platform-api's quarantine semantics (#24).
- `get_recent_failures` fans out per-submission fetches and memoizes the
  org roster (#33).
- OAuth `refresh_token` grant, Cognito-backed (#7, #8).
- Graceful handling of HTTP 402 `plan_limit_exceeded` as a friendly
  tool result (#6).
- `web_url` deep-links point at `buildpulse.io` (#9).
- Go toolchain tracked via `go-version-file`; dependency bumps for
  Inspector findings; `mcp-remote` image built on the current Go.

## mcp-v0.1.6 — 2026-06-06

Tagged and built; the GitHub Release carries all five binaries. The
npm publish step of the release workflow failed (`E404` from the
registry), so **`0.1.6` was never published to npm or the MCP
Registry** — both still serve `0.1.5`. Included:

- New tools: `list_repositories`, `get_submission_test_results` (#2,
  #3), `get_recent_failures` (#4).
- `find_flaky_tests` gained `pass_rate`, `avg_duration_ms` (#4) and
  `time_consumed` (#1).
- Accept both `bp_<64-hex>` and legacy 40-hex API tokens.
- Hosted server: stateless Streamable HTTP so multiple replicas are
  safe; DynamoDB-backed OAuth store; Cognito identity bridged to
  `mcpSessions`; RFC 9728 protected-resource metadata; RDS CA bundle
  in the image.
- Docs point token creation at `buildpulse.io` (#5).

## mcp-v0.1.5 — 2026-05-17

First version published to npm and listed on the MCP Registry as
`io.github.BuildPulseLLC/buildpulse-mcp`. (`0.1.2`–`0.1.4` were
same-day release attempts that failed on the registry publish step and
were left as draft releases.)

- OAuth 2.1 scaffold: PKCE, dynamic client registration, Cognito Hosted
  UI env wiring.
- `server.json` and `mcpName` for the MCP Registry; `PUBLISH.md`.
- Release workflow publishes to the registry via GitHub OIDC with npm
  provenance.

## mcp-v0.1.1 — 2026-05-17

Initial public repository, split out from `BuildPulseLLC/platform-api`.
Five tools (`list_my_organizations`, `find_flaky_tests`,
`get_test_history`, `list_recent_submissions`, `get_repo_flakiness`,
`get_repo_coverage`), four prompts, two resource templates, stdio and
Streamable HTTP transports.
