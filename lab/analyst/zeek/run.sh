#!/usr/bin/env bash
# Run on Analyst VM on the host-only interface (adjust IFACE).
set -euo pipefail
IFACE="${IFACE:-eth1}"
OUT="${OUT:-/var/log/agentdetect/zeek}"
mkdir -p "$OUT"
cd "$OUT"
zeek -i "$IFACE" "$(dirname "$0")/local.zeek"
