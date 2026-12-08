#!/usr/bin/env bash
# Run on Analyst VM. Requires RUN_ID. Zeek logs go under the per-run folder.
set -euo pipefail
: "${RUN_ID:?RUN_ID is required (per-run capture folder)}"
IFACE="${IFACE:-eth1}"
OUT="${OUT:-/var/log/agentdetect/runs/${RUN_ID}/zeek}"
mkdir -p "$OUT"
cd "$OUT"
zeek -i "$IFACE" "$(dirname "$0")/local.zeek"
