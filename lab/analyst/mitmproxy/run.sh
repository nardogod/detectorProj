#!/usr/bin/env bash
# Run on Analyst VM. Requires RUN_ID. Writes to /var/log/agentdetect/runs/<run_id>/.
set -euo pipefail
: "${RUN_ID:?RUN_ID is required (per-run capture folder)}"
RUN_DIR="/var/log/agentdetect/runs/${RUN_ID}"
mkdir -p "$RUN_DIR"
export RUN_ID
mitmdump \
  --mode reverse:http://192.168.56.20:3000 \
  --listen-host 192.168.56.10 \
  --listen-port 80 \
  -s "$(dirname "$0")/json_logger.py" \
  --set block_global=false
