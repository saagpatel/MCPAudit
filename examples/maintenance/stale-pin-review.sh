#!/usr/bin/env bash
set -euo pipefail

out_dir="${1:-mcp-audit-maintenance}"
mkdir -p "$out_dir"

mcp-audit discover > "$out_dir/discovered-servers.txt"
mcp-audit pin --status --json > "$out_dir/pin-status.json"
# Exit code 1: a config could not be read in full, so nobody can say which pins are stale.
if ! mcp-audit pin --stale --json > "$out_dir/stale-pins.json"; then
  echo "Stale pin review stopped; fix the problem named above and rerun. No pins were changed." >&2
  exit 1
fi

cat <<'MSG'
MCPAudit stale pin review written.

Review stale-pins.json. If a listed server was intentionally removed, run its
clear_command, which removes only that pin:

  mcp-audit pin --clear <server>

No pins were changed by this script.
MSG
