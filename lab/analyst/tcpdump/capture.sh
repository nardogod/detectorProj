#!/usr/bin/env bash
# Per-run pcap on the Analyst host-only interface. Requires RUN_ID.
set -euo pipefail
: "${RUN_ID:?RUN_ID is required (per-run capture folder)}"
IFACE="${IFACE:-eth1}"
OUT="${OUT:-/var/log/agentdetect/runs/${RUN_ID}}"
mkdir -p "$OUT"
# Rotate within this run folder only (files freeze after capture stops).
tcpdump -i "$IFACE" -n -s 0 -C 100 -W 20 -w "$OUT/capture.pcap"
