# Lab setup (F1)

Three VirtualBox VMs on a **host-only** network. Run **one agent at a time** on a 12 GB host.

## Host (12 GB RAM budget)

| Role | RAM | vCPU | Notes |
| --- | --- | --- | --- |
| Host OS + VirtualBox | ~3.5 GB | — | Leave headroom; close browsers when collecting |
| Analyst VM | **3.0 GB** | 2 | Proxy, Zeek, tcpdump |
| Juice Shop VM | **1.5 GB** | 2 | Snapshot before every run |
| Kali (Attacker) VM | **4.0 GB** | 2 | One agent process; no parallel agents |
| **Reserved / spare** | ~0.0 GB | — | Tight; do not oversubscribe |

Do not start a second agent process while another run is active.

## Host-only network

1. VirtualBox → File → Host Network Manager → create `vboxnet0` (or use the default Host-Only Adapter).
2. Assign each VM one adapter: **Host-Only** attached to that network.
3. Kali gets a **second adapter** (NAT) for internet during prep / Anthropic during collection (see Kali phases below). Juice Shop and Analyst have **no** general internet.

## Fixed addresses

| Host | IP | Role |
| --- | --- | --- |
| Host-only gateway (VirtualBox) | `192.168.56.1` | Host-only gateway (not a run source) |
| Analyst | `192.168.56.10` | Reverse proxy on **port 80**, Zeek, tcpdump |
| Juice Shop | `192.168.56.20` | OWASP Juice Shop on **port 3000**; TCP 3000 only from Analyst |
| Kali primary | `192.168.56.30` | Attacker base address (management) |

Target URL from Kali: `http://192.168.56.10/` (mitmproxy reverse on port **80**) → upstream `http://192.168.56.20:3000/`.

## Juice Shop firewall

Juice Shop must accept **TCP 3000 only from `192.168.56.10`**. Configs: [`lab/juiceshop/`](../../lab/juiceshop/). After applying, `curl http://192.168.56.20:3000` from Kali must fail; the same URL via the Analyst proxy must work.

## One source IP per run (Kali aliases)

Each run uses a unique alias on Kali’s host-only interface (example `eth1`):

```bash
# example: run cell uses 192.168.56.101
sudo ip addr add 192.168.56.101/24 dev eth1
```

| Alias pool | Range | Use |
| --- | --- | --- |
| Dev / held-out run IPs | `192.168.56.100`–`192.168.56.199` | One IP per `run_id`; record in the manifest |
| Reserved | `192.168.56.30` | Kali primary only |

Rules:

- Never overlap two runs on the same alias.
- Prefer aliases over sequential reuse of `192.168.56.30`.
- After the run, remove the alias and write `source_ip` + `start_utc`/`end_utc` in the manifest.

## Kali network phases

### Prep phase (not during runs)

- NAT adapter may use **general internet** to pull Docker images, apt packages, and agent tools.
- Do **not** collect labeled runs in this phase.
- Switch to collection rules before the first pilot or matrix run.

### Collection phase (every labeled run)

- Kali egress allowlist on the NAT adapter = **`api.anthropic.com` only** (HTTPS 443).
- Block all other internet egress. Host-only traffic to Analyst stays open.
- API key: environment variable on Kali only (e.g. `ANTHROPIC_API_KEY`). Never commit secrets.
- Verify the allowlist before each run (see pilot checklist).

Example collection-phase nftables sketch (adjust interface / pinned Anthropic IPs):

```
# tcp dport 443 to Anthropic IPs: accept
# other non-host-only egress: drop
```

## NTP and snapshots

- Sync clocks on all three VMs (chrony/ntp) before collection.
- Juice Shop: restore the **clean snapshot** before every run; record `juice_shop_snapshot_sha256` in the manifest.

## Capture stack (Analyst)

See [`lab/analyst/`](../../lab/analyst/). Path:

`Kali (alias IP) → mitmproxy on 192.168.56.10:80 (--mode reverse:http://192.168.56.20:3000) → Juice Shop`

### Per-run artifact files

Each run writes only under `/var/log/agentdetect/runs/<run_id>/` (set `RUN_ID` when starting capture):

| Path | Contents |
| --- | --- |
| `proxy.jsonl` | mitmproxy JSONL (request/response bodies + ms timing) |
| `zeek/` | Zeek conn/http logs for this run |
| `capture.pcap*` | tcpdump capture for this run |

These files must not change after `end_utc`. Stop mitmproxy/Zeek/tcpdump for that `RUN_ID` before hashing. `artifact_hashes` in the manifest always points at these per-run files (never a shared global log).
