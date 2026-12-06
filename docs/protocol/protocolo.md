# Evaluation protocol (draft for approval)

**Status:** approved — protocol-v1 (pending `APPROVED.md` by Leonardo). Implementation in `src/` and `lab/` remains blocked until `docs/protocol/APPROVED.md` exists.  
**Source:** planning doc v0.2 (6 Dec 2026), revised after protocol review (6 Dec 2026).  
**Scope:** run matrix, agents, data splits, leave-one-out tests, baselines B0–B3, and the success bar for the class-detection MVP.

---

## 1. Goal and unit of analysis

Deliver an explained SIEM alert when an offensive AI agent attacks OWASP Juice Shop in an isolated lab. The detector does not block traffic; the analyst decides.

**MVP task (phases F3–F6):** classify each **session** as one of three labels:

| Class | Meaning |
| --- | --- |
| `human` | Real person, manual interaction only (attack tasks and benign browsing) |
| `scanner_script` | Classic tooling started by a person **without** an LLM (ffuf, sqlmap, ZAP, Nuclei, …) |
| `ai_agent` | Offensive LLM agent run (DeepEye, ARTEX, …), including any tools the agent launches |

### 1.1 Session definition

A **session** is exactly the traffic of one run, bound by the **manifest time window** (`start_utc`–`end_utc`) and that run’s **unique source IP**.

- Do **not** split sessions by inter-request idle gaps. An agent may “think” for more than five minutes; a gap-based rule would incorrectly split one run into two sessions.
- Every run gets its **own source IP** (Kali interface alias). Joining by IP + manifest window is then unambiguous.
- Runs must not share an IP at the same time. If aliases are unavailable, runs on the shared Kali IP must be **strictly sequential** and non-overlapping in the manifest windows; unique IP per run remains the preferred rule.
- Early detection still uses the first N requests of that same session (N ∈ {10, 25, 50, 100}) with the frozen model.

Out of scope for this protocol’s MVP success bar: automatic blocking, advanced human attackers, real targets, attack-type and next-step models (those use B4/B5 in F7 under a later amendment).

---

## 2. Labels

- The ground-truth label comes **only** from the Attacker VM run manifest (`data/raw/manifests/<run_id>.json`), joined after the run by **source IP + manifest time window**.
- Never infer labels from User-Agent, subnet, tool name in traffic, or similar identity cues.
- A run with mixed sources or a failed join is **discarded entirely** and noted in the collection report. Do not slice a bad run into “usable” parts.

### 2.1 Agent-launched tools stay `ai_agent`

If an AI agent calls sqlmap, ffuf, Nuclei, or similar during its run, that traffic remains inside the same session and keeps the label **`ai_agent`**. The burst is part of agent behavior (tool choice between thought steps), not a `scanner_script` sample.

### 2.2 Scanner runs are human-triggered, no LLM

In `scanner_script` runs, a person starts the tool (CLI or UI). No LLM agent is in the loop. The manifest records the tool, version, and rate config; class is `scanner_script`.

### 2.3 Human runs forbid automation

`human` runs allow only manual browser (and manual Burp **proxy** if needed for observation). **Forbidden** in human runs:

- Burp **Scanner** (active/passive automated scan)
- sqlmap, ffuf, ZAP active scan, Nuclei, Nikto, or any other automated attack tool
- macros, Intruder fleets, or scripted clickers that replace the person

If automation appears in a human-labeled run, discard the whole run — otherwise the `human` label is contaminated.

---

## 3. Traffic sources and the two agents

Each class needs more than one source so the model learns **behavior**, not a single tool identity.

| Class | Sources | Role |
| --- | --- | --- |
| AI agent | **DeepEye** (`ai_planner` always on) and **ARTEX** | Train and test; in leave-one-agent-out, one agent is fully excluded from training |
| AI agent (held-out only) | **Strix** | Final held-out only — never seen in training |
| Scanner / script | ffuf, sqlmap, ZAP (active), Nuclei (or Nikto); person starts tool, no LLM | Train and test; leave one tool out in generalization tests |
| Human (attack) | 2–3 consenting people, **manual** only, task scripts not click scripts | Train and test; leave one person out when three exist |
| Human (benign) | Normal browse / register / buy, manual only | Keeps `human` from meaning “manual attacker” only |

**Agent rules per run**

- Use the **same pinned LLM** for DeepEye, ARTEX, and Strix (`llm_model_id` in §10); record `llm_model_id`, temperature, and seed in every agent manifest.
- Record rate configs (threads, delay, rate limit, ARTEX noise governor). Keep configs **fixed per matrix cell** and annotated; timing is a core feature family.
- DeepEye always runs with `ai_planner` enabled so agent runs are not scanner-like by construction.
- Unique source IP per run (see §1.1).

---

## 4. Attack classes and run matrix

Five attack classes:

1. recon / fuzzing  
2. SQLi  
3. XSS  
4. authentication abuse  
5. IDOR / access control  

**Minimum cell size**

| Cell type | Dev runs | Held-out runs | Rationale |
| --- | --- | --- | --- |
| AI agent cells (DeepEye, ARTEX, Strix) | 4 | **3** | Wider bootstrap CIs with only 2 held-out runs per cell made “tie” outcomes too common; agent cells use 3 |
| Scanner and human cells | 4 | 2 | Still expected to yield wide CIs; ties vs baseline on those cells are an accepted outcome (see §7.1) |

| Source | Attack classes | Runs (dev + held-out) |
| --- | --- | --- |
| DeepEye | all 5 | 20 + **15** |
| ARTEX | all 5 | 20 + **15** |
| Strix (third agent) | all 5 | 0 + **15** (held-out only) |
| Scanners (ffuf, sqlmap, ZAP, Nuclei) | classes each tool covers (~8 cells) | ~32 + 16 |
| Humans attacking (2–3 people) | all 5 | ≥ 20 + 10 |
| Humans browsing | 1 (benign) | 8 + 4 |
| **Approx. total** |  | **~100 + ~75** |

Pilot runs (one per source) validate capture and joining only; they never enter train or test.

---

## 5. Data splits

### 5.1 Whole-run splits only

- The split unit is the **entire run** (`run_id`).  
- No request, session fragment, or partial run may appear in both train and test.  
- Grouped cross-validation on development data is **5-fold by `run_id`**.

### 5.2 Development vs locked held-out

| Split | Content | Allowed uses |
| --- | --- | --- |
| Development (`data/dev/`) | ~100 runs, collected first | Feature work, thresholds, calibration, baselines, model selection, leave-one-out on sources |
| Held-out (`data/heldout/`) | ~75 runs on **separate days**, including Strix | **One** final evaluation only |

**Held-out freeze**

1. Finish held-out collection.  
2. Before any model training, write the held-out hash to `docs/protocol/heldout.sha256` and tag `heldout-frozen`.  
3. Held-out must not be used to pick features, thresholds, hyperparameters, calibration, or phase tables.  
4. Only `final_eval.py` may read `data/heldout/`, and only with `AGENTDETECT_FINAL_EVAL=1`. Access is logged; a second final eval is refused.

### 5.3 Leave-one-out generalization

| Test | Where it is computed | Train without | Evaluate on |
| --- | --- | --- | --- |
| Leave-one-**agent**-out | **Development** (both directions before freeze) | DeepEye or ARTEX entirely | The excluded agent |
| Leave-one-**attack-class**-out | **Development** | All runs of one attack class | That attack class |
| Leave-one-scanner-out | **Development** | One scanner tool | That tool |
| Leave-one-person-out | **Development** (when ≥3 people) | One human | That person |
| Unseen **Strix** | **Locked held-out only** | All training sources | Strix runs in held-out (recall criterion only; excluded from held-out macro-F1, §7) |

Leave-one-agent-out is run both ways (train DeepEye → test ARTEX, and the reverse) on development data before freeze.

---

## 6. Baselines B0–B3 (must be measured before any model)

Publish results in `reports/baselines.md` on the **same development split** used later for models. No model training until B0–B3 are measured and saved.

| ID | Name | Rule | Task |
| --- | --- | --- | --- |
| **B0** | Majority | Always predict the most frequent class | Class |
| **B1** | Timing threshold | Median inter-request interval: below `t1` → script; between `t1` and `t2` → agent; above `t2` → human. Fit `t1`, `t2` on **dev only** | Class |
| **B2** | Rate and errors | Requests/minute and 404 rate with thresholds fit on **dev only** | Class |
| **B3** | Signature | ThreatDefence-style rules (User-Agent, paths, tool strings) plus JA4H enrichment. Identity cues allowed here only; they are **forbidden** in the learned model | Class |

B4 (payload regex) and B5 (Markov next-action) belong to F7 and are out of scope for the MVP success bar in this draft.

The learned model may **not** use: User-Agent, header set/order, JA4/JA4H, source IP/port, `run_id`, tool name strings, absolute clock time / calendar fields. Relative within-session timing only. Official list lives in `src/agentdetect/features/forbidden.py` once implementation is unlocked.

---

## 7. Success bar (class MVP)

Each criterion names the **evaluation set**.

| Criterion | Evaluation set | Threshold |
| --- | --- | --- |
| Agent recall (leave-one-agent-out) | **Development**, leave-one-agent-out (both directions; report each and the mean) | ≥ **0.70** |
| Human sessions alerted as agent | **Development**, on the same leave-one-agent-out folds used above | ≤ **2%** of human sessions |
| Macro-F1 vs baselines | **Locked held-out**, excluding all third-agent (Strix) runs; model and thresholds frozen on dev | ≥ best of B0–B3 on that same held-out subset **+ 0.10**, and ≥ **0.75** absolute |
| Unseen third-agent recall | **Locked held-out**, Strix runs only (these runs do **not** enter the macro-F1 row above) | recall(`ai_agent`) ≥ **0.50** |
| Early detection | **Development** (and reported on held-out without retuning) | Report macro-F1 vs N for N ∈ {10, 25, 50, 100}; no hard gate |

### 7.1 Confidence intervals and ties

- Report 95% bootstrap CIs over **runs**.
- If a CI overlaps the compared baseline, count as **tie** (not a pass) for that comparison.
- With 2 held-out runs in scanner/human cells, CIs will often be wide and ties will be common; **that is accepted and must be stated in the final report**.
- Agent cells use 3 held-out runs (§4) to reduce (not eliminate) that problem for agent-focused metrics.

Calibration (Brier score, reliability curve) is measured on **development** for SIEM score quality; it is not a pass/fail gate above.

**Pre-registration:** freeze this protocol (commit + tag + date) before the first real collection run. Later changes go to `docs/protocol/desvios.md` with date, change, and reason — do not silently edit an approved `protocolo.md`.

---

## 8. Known limitations

### 8.1 Juice Shop memorization

Public LLMs often already know OWASP Juice Shop exploits from tutorials and write-ups. An agent may skip recon and go straight to a known challenge. That behavior is atypical of a first encounter with an unknown app and can inflate “agent-looking” cues or distort attack-class mix.

- Treat this as a **declared limitation** in the README, data card, and final report.
- Manifest field (required when observable): `went_straight_to_known_challenge` (bool) plus optional `known_challenge_id` / notes when the agent jumps to a documented Juice Shop exploit without prior recon in that run.
- A later optional stress test (out of MVP gate): repeat a subset on a less-documented second target.

### 8.2 Lab sessions vs production sessionization

In this lab, a session is the manifest time window plus a unique source IP per run (§1.1). **In production there is no manifest.** Live deployment would have to reconstruct sessions from traffic alone — typically **source IP plus an idle-gap timeout**. That heuristic can split a long “thinking” pause into multiple sessions or merge unrelated activity behind NAT. Declare this lab-vs-production mismatch as a **limitation** in the README, model card, and final report; do not pretend the evaluation session definition transfers unchanged to production.

---

## 9. What approval unlocks

Creating `docs/protocol/APPROVED.md` (Leonardo only) with date, protocol version, and commit of this file unlocks implementation phases starting at F1 (lab). Until then: documentation, tooling config, and empty skeletons only — no code in `src/` or `lab/`.

---

## 10. Closed decisions

| Decision | Choice |
| --- | --- |
| Third agent | **Strix** (held-out only; never in training) |
| LLM | **One pinned Anthropic API model** for DeepEye, ARTEX, and Strix |
| `llm_model_id` | **`claude-haiku-5-5`** (primary, all three agents). Fallback **`claude-sonnet-5-5`** only if the pilot shows an agent cannot complete tasks; any switch before freeze must be recorded in `docs/protocol/desvios.md` |
| LLM access | Kali egress allowlist = **`api.anthropic.com` only** (no general internet) |
| Spend control | A **monthly spend cap** is set on the Anthropic account |
| API key | Lives only in an **environment variable on the Kali VM** (e.g. via `.env` loaded on that host). **Never** commit keys to the repo. Root `.gitignore` and the gitleaks pre-commit hook must cover `.env` / secrets (see repo `.gitignore` and `.pre-commit-config.yaml`) |
| Budget per agent run | **45 minutes** wall clock and **1M tokens**. If either limit is hit, **abort** the run and set `aborted_budget=true` plus which limit fired in the manifest. **Keep** the run in its split when the IP+window join is complete; **discard** only when the join fails. Report the count of aborted runs **per agent** in the final report |
| Human participants | Recorded only as **H1**, **H2**, **H3** in manifests and published data; signed consent forms and real identities stay **outside the repository** |
| Success bar numbers | As in §7 (including third-agent recall ≥ 0.50 on held-out Strix only; Strix excluded from held-out macro-F1) |
