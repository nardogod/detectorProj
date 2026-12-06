# Data directory

Corpus files are not committed. Only this README is tracked.

| Path | Role |
| --- | --- |
| `raw/manifests/` | Run manifests (`run_id`.json) |
| `raw/` | Proxy JSONL, Zeek logs, pcaps (hashed in manifests) |
| `interim/` | Derived transforms |
| `dev/` | Development split |
| `heldout/` | Locked final split — do not read outside `final_eval.py` |
