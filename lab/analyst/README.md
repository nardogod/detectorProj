# Analyst VM capture stack

Configs for the Analyst host (`192.168.56.10`). Traffic path:

`Kali (alias IP) → mitmproxy (:80) → Juice Shop (192.168.56.20:3000)`

| Path | Purpose |
| --- | --- |
| `mitmproxy/json_logger.py` | Addon: JSONL with request/response bodies and ms timing |
| `mitmproxy/run.sh` | Launch mitmdump reverse proxy on port 80 |
| `zeek/local.zeek` | conn + http logging on the host-only interface |
| `tcpdump/capture.sh` | Rotating pcap with sha256 listing helper |

Logs land under `/var/log/agentdetect/` on the Analyst VM (create before first run).
