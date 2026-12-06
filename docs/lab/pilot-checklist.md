# Pilot run checklist (F1)

One pilot per source. Pilots validate capture and label join only — **never** enter train or test.

## Before the pilot

- [ ] Host RAM budget respected (Kali 4 GB, Analyst 3 GB, Juice Shop 1.5 GB); only one agent will run
- [ ] Host-only network up; fixed IPs match `docs/lab/setup.md`
- [ ] Kali is in **collection phase** (egress allowlist = `api.anthropic.com` only); verify allowlist before this run
- [ ] Analyst: mitmproxy on **port 80**, Zeek, and tcpdump running (`lab/analyst/`)
- [ ] Juice Shop firewall applied (`lab/juiceshop/`); from Kali, `curl http://192.168.56.20:3000` **must fail**
- [ ] From Kali, `curl http://192.168.56.10/` reaches Juice Shop via the proxy
- [ ] Juice Shop restored to the clean snapshot; snapshot sha256 noted
- [ ] NTP synced on Kali, Analyst, and Juice Shop
- [ ] API key present in Kali env only
- [ ] Unique Kali IP alias assigned for this `run_id`
- [ ] Empty manifest draft opened (`RunManifest` fields known)

## During the pilot

- [ ] Record `start_utc` (UTC, offset +00:00) when traffic begins
- [ ] Traffic path: Kali alias → Analyst proxy `:80` → Juice Shop `:3000`
- [ ] Confirm proxy JSONL lines show request **and** response bodies plus `duration_ms`
- [ ] Confirm Zeek `conn`/`http` logs grow
- [ ] Confirm tcpdump pcap rotates / grows
- [ ] On budget hit: stop, set `aborted_budget=true` and `budget_limit_fired`
- [ ] If the agent skips recon to a known challenge: set `went_straight_to_known_challenge`

## After the pilot

- [ ] Record `end_utc` (UTC, offset +00:00)
- [ ] Remove the Kali IP alias
- [ ] Compute sha256 for proxy log, Zeek log bundle, and pcap; fill `artifact_hashes`
- [ ] Fill `juice_shop_snapshot_sha256`, `source_ip`, class-specific fields (`agent_name` / `llm_model_id` / `participant_id` / tool version)
- [ ] Run the join checker (must print `PASS`):
  ```
  agentdetect check-run data/raw/manifests/<run_id>.json /var/log/agentdetect/proxy.jsonl \
    --zeek-logs <zeek-bundle> --pcap <pcap-file>
  ```
- [ ] If join incomplete / checker `FAIL` → **discard** the run; if aborted but join OK → **keep** and count in aborted stats
- [ ] Store manifest under `data/raw/manifests/<run_id>.json` on the collection machine
- [ ] Mark pilot as non-train / non-test in the collection report

## Exit criterion for F1

- [ ] At least one successful pilot per planned source family (agent, scanner, human) with 100% join of captured requests to the manifest window
