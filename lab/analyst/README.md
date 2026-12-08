# Analyst VM capture stack

Configs for the Analyst host (`192.168.56.10`). Traffic path:

`Kali (alias IP) → mitmproxy (:80) → Juice Shop (192.168.56.20:3000)`

## Per-run capture directory

Every labeled run uses a dedicated folder that must not change after `end_utc`:

`/var/log/agentdetect/runs/<run_id>/`

| File | Writer |
| --- | --- |
| `proxy.jsonl` | mitmproxy addon (`RUN_ID` env) |
| `zeek/` | Zeek logs for this run |
| `capture.pcap*` | tcpdump for this run |

Set `RUN_ID` before starting capture scripts. Stop capture after the attacker fully stops and after recording `end_utc`, then hash these files into `artifact_hashes`.

| Path | Purpose |
| --- | --- |
| `mitmproxy/json_logger.py` | Addon: JSONL with request/response bodies and ms timing |
| `mitmproxy/run.sh` | Launch mitmdump reverse proxy on port 80 (`RUN_ID` required) |
| `zeek/local.zeek` | conn + http logging on the host-only interface |
| `zeek/run.sh` | Zeek into `runs/<run_id>/zeek/` |
| `tcpdump/capture.sh` | Per-run pcap under `runs/<run_id>/` |
| `tcpdump/hash_pcaps.sh` | sha256 listing helper for the run folder |
