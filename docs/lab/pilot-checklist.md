# Pilot run checklist (F1)

One pilot per source. Pilots validate capture and label join only — **never** enter train or test.

## Before the pilot

- [ ] Host RAM budget respected (Kali 4 GB, Analyst 3 GB, Juice Shop 1.5 GB); only one agent will run
- [ ] Host-only network up; fixed IPs match `docs/lab/setup.md`
- [ ] Kali is in **collection phase** (egress allowlist = `api.anthropic.com` only); verify allowlist before this run
- [ ] Choose `run_id`; create `/var/log/agentdetect/runs/<run_id>/` on Analyst
- [ ] Export `RUN_ID=<run_id>` and start mitmproxy (port 80), Zeek, and tcpdump for that run (`lab/analyst/`)
- [ ] Juice Shop firewall applied (`lab/juiceshop/`); from Kali, `curl http://192.168.56.20:3000` **must fail**
- [ ] From Kali, `curl http://192.168.56.10/` reaches Juice Shop via the proxy
- [ ] Juice Shop restored to the clean snapshot; snapshot sha256 noted
- [ ] NTP synced on Kali, Analyst, and Juice Shop
- [ ] API key present in Kali env only
- [ ] Unique Kali IP alias assigned for this `run_id`
- [ ] Empty manifest draft opened (`RunManifest` fields known)

## During the pilot

- [ ] Record `start_utc` (UTC, offset +00:00) **before** launching the agent, scanner, or browser
- [ ] Launch the agent/tool/browser; traffic path: Kali alias → Analyst proxy `:80` → Juice Shop `:3000`
- [ ] Confirm `runs/<run_id>/proxy.jsonl` grows with request **and** response bodies plus `duration_ms`
- [ ] Confirm `runs/<run_id>/zeek/` and `runs/<run_id>/capture.pcap*` grow
- [ ] On budget hit: stop, set `aborted_budget=true` and `budget_limit_fired`
- [ ] If the agent skips recon to a known challenge: set `went_straight_to_known_challenge`
- [ ] Stop the agent/tool/browser completely
- [ ] Record `end_utc` (UTC, offset +00:00) **after** it has fully stopped
- [ ] Stop mitmproxy, Zeek, and tcpdump for this `RUN_ID` so per-run files freeze

## After the pilot

- [ ] Remove the Kali IP alias
- [ ] Compute sha256 of `proxy.jsonl`, the Zeek bundle, and pcap under `runs/<run_id>/`; fill `artifact_hashes`
- [ ] Fill `juice_shop_snapshot_sha256`, `source_ip`, class-specific fields (`agent_name` / `llm_model_id` / `participant_id` / tool version)
- [ ] Run the join checker (must print `PASS`):
  ```
  agentdetect check-run data/raw/manifests/<run_id>.json \
    /var/log/agentdetect/runs/<run_id>/proxy.jsonl \
    --zeek-logs /var/log/agentdetect/runs/<run_id>/zeek.tgz \
    --pcap /var/log/agentdetect/runs/<run_id>/capture.pcap
  ```
- [ ] If join incomplete / checker `FAIL` → **discard** the run; if aborted but join OK → **keep** and count in aborted stats
- [ ] Store manifest under `data/raw/manifests/<run_id>.json` on the collection machine
- [ ] Mark pilot as non-train / non-test in the collection report

## Exit criterion for F1

- [ ] At least one successful pilot per planned source family (agent, scanner, human) with 100% join of captured requests to the manifest window
