#!/usr/bin/env bash
# Builds the ChatGPT plugin package (the ZIP uploaded in the OpenAI portal)
# for the pinned ChatGPT surface version. See docs/chatgpt-plugin.md.
#
#   scripts/chatgpt-package.sh <package-dir> <out.zip>
#
# <package-dir> holds plugin.json, mcp.json, assets/ and skills/. The
# package is kept outside this public repository because plugin.json carries
# the review details (reviewer test cases, the demo recording URL).
#
# The script copies the directory, writes the version from
# internal/mcpserver/chatgpt_surface.json into plugin.json, checks that
# mcp.json points at the production server with OAuth, and zips the copy.
# It does not upload or submit anything.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <package-dir> <out.zip>" >&2
  exit 2
fi
src=$1
out=$2
repo=$(cd "$(dirname "$0")/.." && pwd)
surface="$repo/internal/mcpserver/chatgpt_surface.json"

for f in plugin.json mcp.json; do
  if [ ! -f "$src/$f" ]; then
    echo "missing $src/$f" >&2
    exit 1
  fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/pkg"
(cd "$src" && tar --exclude .DS_Store -cf - .) | (cd "$work/pkg" && tar -xf -)

python3 -I - "$surface" "$work/pkg/plugin.json" "$work/pkg/mcp.json" <<'PY'
import json, sys
surface_path, plugin_path, mcp_path = sys.argv[1:4]
version = json.load(open(surface_path))["version"]
plugin = json.load(open(plugin_path))
old = plugin.get("version")
plugin["version"] = version
with open(plugin_path, "w") as f:
    json.dump(plugin, f, indent=2, ensure_ascii=False)
    f.write("\n")
servers = json.load(open(mcp_path)).get("mcpServers", {})
bp = servers.get("buildpulse", {})
if bp.get("url") != "https://mcp.buildpulse.io/mcp":
    sys.exit("mcp.json: mcpServers.buildpulse.url must be https://mcp.buildpulse.io/mcp")
auth = bp.get("extensions", {}).get("com.openai", {}).get("auth", {})
if auth.get("type") != "oauth":
    sys.exit("mcp.json: the server must declare OAuth (extensions.com.openai.auth.type), or the portal reads it as No Auth")
notes = plugin.get("extensions", {}).get("com.openai", {}).get("publication", {}).get("release_notes", "")
print("version %s (plugin.json had %s)" % (version, old))
print("release notes: %s" % (notes or "(none: add them before submitting)"))
PY

out_abs=$(cd "$(dirname "$out")" && pwd)/$(basename "$out")
rm -f "$out_abs"
(cd "$work/pkg" && zip -q -r -X "$out_abs" .)
echo "wrote $out_abs"
