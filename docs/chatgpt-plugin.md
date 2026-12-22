# The ChatGPT plugin surface

BuildPulse is listed in ChatGPT as the plugin "BuildPulse". OpenAI reviewed it
against a snapshot of this server: the tool list (names, titles, descriptions,
input and output schemas, annotations) and the server instructions. OpenAI
scans the live server again before publishing and then daily once published.
A tool whose definition changed is held for review, and a new tool stays
unavailable until it passes.

So ChatGPT sessions are not served what the code registers today. They are
served a pinned, versioned copy of the reviewed surface:

    internal/mcpserver/chatgpt_surface.json

| Version | Submitted  | Source commit | Tools |
|---------|------------|---------------|-------|
| 1.0.0   | 2026-11-20 | 924cc08 (#84) | 12    |

## How it works

- **Which sessions.** An OAuth session whose authorization code was delivered
  to a ChatGPT host (`chatgpt.com`, `openai.com`, and their subdomains) is a
  ChatGPT session. This is the same rule as the sandbox grant
  (`cmd/mcp-remote/sandbox_grant.go`). The server records the surface on the
  session when it mints the token (`mcpSessions.clientSurface`). On each
  `/mcp` request it looks the token up (`cmd/mcp-remote/surface.go`) and
  caches the answer for ten minutes. The OpenAI portal's own connection, the
  one its scanner uses, is a ChatGPT client registered with a `chatgpt.com`
  callback, so the scan lands on this surface too.
- **What they get.** The tool definitions and instructions in the file,
  exactly. A ChatGPT session gets no other tool, whatever the switches
  (`MCP_JOB_EXEC_TOOL`, `MCP_UBUNTU26_FIX_TOOL`, the sandbox switches) say.
  A call to any other tool is refused.
- **What is not pinned.** Calls run the live handler of the tool with that
  name. A fix to what a tool returns reaches ChatGPT on deploy. A change to
  what a tool says about itself does not, until it ships as a new version.
- **`MCP_SANDBOX_TOOLS_CHATGPT`.** Keep it `false`, as it is in production.
  The consent screen would offer ChatGPT users a sandbox grant, but no
  ChatGPT version lists the sandbox tools, so the grant could not be used.
  Turn it on only together with a ChatGPT version whose pinned surface
  lists them.
- **Everyone else.** Claude, Cursor, other OAuth clients and `bp_` API tokens
  get the live surface, unchanged.

Keep the live handlers compatible with the pinned definitions. OpenAI's
review docs ask for exactly this while an update is held.
`TestChatGPTPinnedToolsHaveCompatibleLiveHandlers` checks the input side:
every pinned tool has a live handler, and the live input schema accepts
every call the pinned one allows.

Known gap in 1.0.0: `get_runner_usage` changed its response shape in #85
(2026-11-22, after the submission). The pinned output schema still requires
`pricing.speedup_vs_hosted`, and the live response omits it and adds the
`hosted_list_price_usd` fields. A client that validates the output strictly
against the reviewed schema would reject that tool's result. Version 1.1.0
should pin the current output schema.

## The guard tests

`internal/mcpserver/chatgpt_surface_test.go`:

- `TestChatGPTSurfaceIsPinned` fails when the file changes but its version
  does not. Each submitted version's digest is recorded in
  `reviewedChatGPTSurfaces`.
- `TestChatGPTSessionIsServedThePinnedSurface` fails when a ChatGPT session
  (with every switch on) is served anything other than the file.
- `TestChatGPTSurfaceMakesNoComparativeClaims` applies the same
  no-comparison rule as `TestModelFacingTextMakesNoComparativeClaims`. Text a
  model reads must not compare speed, price or savings with other products.
  OpenAI's scanner rejects that.

`cmd/mcp-remote/surface_test.go` covers how sessions are matched and the
wired `/mcp` route.

## Shipping a new ChatGPT version

1. **Edit the surface.** Change `internal/mcpserver/chatgpt_surface.json` and
   bump `"version"` (e.g. `1.0.0` to `1.1.0`). To take what the live server
   now registers, dump the live list (for example, `tools/list` from a
   general session) and copy the tools you want into the file. Keep the
   instructions consistent with the tools you list. Run the no-comparison
   test.
2. **Record the digest.** Run `go test ./internal/mcpserver -run ChatGPT`. It
   fails and prints the new digest. Add `"1.1.0": "<digest>"` to
   `reviewedChatGPTSurfaces`. Update the version table above and
   `TestChatGPTSurfaceToolNames` if the tool list changed.
3. **Rebuild the package.** The package source is kept outside this public
   repository because it carries the reviewer test cases and demo URL. It is
   in the operator workspace at `brain/openai-plugin/buildpulse/`. Update the
   release notes in `plugin.json`
   (`extensions.com.openai.publication.release_notes`) and the test cases if
   the tools changed. Then run:

       scripts/chatgpt-package.sh <package-dir> buildpulse-plugin-1.1.0.zip

   The script writes the surface version into `plugin.json`, checks
   `mcp.json`, and zips the package.
4. **Deploy.** Merge to `main`. `build-and-push.yml` deploys to ECS. Confirm
   the deploy finished, then confirm that a ChatGPT session lists the new
   surface.
5. **Submit in the OpenAI portal.** Create a new draft version, upload the
   ZIP, and run Scan Tools. Check the issues found, then submit for review.
   Publish once it is approved. Only one version can be in review at a time.

Deploy before you scan. The scan reads the live server, so scanning first
would capture the old surface.

## Is there an API for this?

As of 2026-12-22, no. OpenAI documents only portal and dashboard actions
(Scan Tools, Submit for review, Publish) for uploading, scanning, submitting
and publishing a plugin. Its docs mention no REST endpoint or CLI for them.
Sources:
[Upload and submit your plugin](https://developers.openai.com/plugins/deploy/submission),
[Remote MCP server review requirements](https://developers.openai.com/plugins/deploy/app-review).
Step 5 stays manual.
