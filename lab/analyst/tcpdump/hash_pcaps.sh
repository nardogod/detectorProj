#!/usr/bin/env bash
# Print sha256 of every pcap under the capture directory (for manifests).
set -euo pipefail
OUT="${OUT:-/var/log/agentdetect/pcap}"
find "$OUT" -type f -name '*.pcap*' -print0 | sort -z | xargs -0 sha256sum
