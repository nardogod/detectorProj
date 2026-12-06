#!/usr/bin/env bash
# Rotating pcap on the Analyst host-only interface.
set -euo pipefail
IFACE="${IFACE:-eth1}"
OUT="${OUT:-/var/log/agentdetect/pcap}"
mkdir -p "$OUT"
# 100 MB files, keep 20 rotations (~2 GB cap).
tcpdump -i "$IFACE" -n -s 0 -C 100 -W 20 -w "$OUT/capture.pcap"
