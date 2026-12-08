#!/usr/bin/env bash
# Print sha256 of every pcap under a per-run capture directory.
set -euo pipefail
: "${RUN_ID:?RUN_ID is required (per-run capture folder)}"
OUT="${OUT:-/var/log/agentdetect/runs/${RUN_ID}}"
find "$OUT" -type f -name '*.pcap*' -print0 | sort -z | xargs -0 sha256sum
