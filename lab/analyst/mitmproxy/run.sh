#!/usr/bin/env bash
# Run on Analyst VM. Listen on port 80; upstream Juice Shop at 192.168.56.20:3000.
set -euo pipefail
mkdir -p /var/log/agentdetect
mitmdump \
  --mode reverse:http://192.168.56.20:3000 \
  --listen-host 192.168.56.10 \
  --listen-port 80 \
  -s "$(dirname "$0")/json_logger.py" \
  --set block_global=false
