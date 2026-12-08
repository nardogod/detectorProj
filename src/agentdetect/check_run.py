"""Pure helpers to validate a pilot run join (manifest ↔ proxy JSONL)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentdetect.manifest import RunManifest


@dataclass(frozen=True)
class JoinCounts:
    """Proxy lines for one source IP relative to the manifest window."""

    matching_ip: int
    inside: int
    outside: int


@dataclass(frozen=True)
class CheckReport:
    """PASS/FAIL outcome and human-readable detail lines."""

    passed: bool
    details: tuple[str, ...]


@dataclass(frozen=True)
class ArtifactPaths:
    """On-disk files whose digests must match the manifest."""

    proxy_log: Path
    zeek_logs: Path | None = None
    pcap: Path | None = None


@dataclass(frozen=True)
class ProxyLine:
    """One parsed proxy JSONL object with its 1-based file line number."""

    line_no: int
    record: dict[str, Any]


def load_manifest(path: Path) -> RunManifest:
    """Load and validate a run manifest JSON file."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return RunManifest.model_validate(raw)


def load_sibling_manifests(manifest_path: Path, run_id: str) -> list[RunManifest]:
    """Load other valid manifests in the same folder (skip self and bad JSON)."""
    siblings: list[RunManifest] = []
    for path in sorted(manifest_path.parent.glob("*.json")):
        if path.resolve() == manifest_path.resolve():
            continue
        sibling = _try_load_manifest(path, run_id)
        if sibling is not None:
            siblings.append(sibling)
    return siblings


def _try_load_manifest(path: Path, skip_run_id: str) -> RunManifest | None:
    """Return a sibling manifest or None if unreadable / same run_id."""
    try:
        manifest = load_manifest(path)
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    if manifest.run_id == skip_run_id:
        return None
    return manifest


def iter_proxy_records(path: Path) -> list[ProxyLine]:
    """Parse JSONL proxy records; skip blank lines."""
    records: list[ProxyLine] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        records.append(ProxyLine(line_no, _parse_proxy_line(line, line_no)))
    return records


def _parse_proxy_line(line: str, line_no: int) -> dict[str, Any]:
    """Parse one proxy JSONL object."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError as exc:
        msg = f"line {line_no}: invalid JSON"
        raise ValueError(msg) from exc
    if not isinstance(data, dict):
        msg = f"line {line_no}: expected object"
        raise ValueError(msg)
    return data


def count_join(records: list[ProxyLine], manifest: RunManifest) -> JoinCounts:
    """Count lines from source_ip inside vs outside the manifest window."""
    inside = 0
    outside = 0
    matching = 0
    target = str(manifest.source_ip)
    for item in records:
        if str(item.record.get("client_ip")) != target:
            continue
        matching += 1
        if _record_in_window(item, manifest.start_utc, manifest.end_utc):
            inside += 1
        else:
            outside += 1
    return JoinCounts(matching_ip=matching, inside=inside, outside=outside)


def _record_in_window(item: ProxyLine, start: datetime, end: datetime) -> bool:
    """True when ts_request_ms falls inside [start, end] inclusive."""
    try:
        stamp = _ms_to_utc(item.record.get("ts_request_ms"))
    except ValueError as exc:
        msg = f"line {item.line_no}: {exc}"
        raise ValueError(msg) from exc
    return start <= stamp <= end


def _ms_to_utc(value: Any) -> datetime:
    """Convert epoch milliseconds to UTC datetime."""
    if not isinstance(value, int):
        msg = "ts_request_ms must be an int"
        raise ValueError(msg)
    return datetime.fromtimestamp(value / 1000, tz=UTC)


def find_ip_window_overlaps(manifest: RunManifest, others: list[RunManifest]) -> list[str]:
    """Return run_ids that share source_ip with an overlapping time window."""
    hits: list[str] = []
    for other in others:
        if other.source_ip != manifest.source_ip:
            continue
        if _windows_overlap(manifest, other):
            hits.append(other.run_id)
    return hits


def _windows_overlap(left: RunManifest, right: RunManifest) -> bool:
    """True when two closed UTC windows overlap."""
    return left.start_utc <= right.end_utc and right.start_utc <= left.end_utc


def sha256_file(path: Path) -> str:
    """Return the lowercase hex sha256 of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifact_hashes(manifest: RunManifest, paths: ArtifactPaths) -> list[str]:
    """Compare on-disk digests to manifest.artifact_hashes; return error strings."""
    errors: list[str] = []
    expected = manifest.artifact_hashes
    _check_one_hash(errors, "proxy_log", paths.proxy_log, expected.proxy_log)
    _check_optional_hash(errors, "zeek_logs", paths.zeek_logs, expected.zeek_logs)
    _check_optional_hash(errors, "pcap", paths.pcap, expected.pcap)
    return errors


def _check_one_hash(errors: list[str], label: str, path: Path, expected: str) -> None:
    """Append an error if the file digest does not match expected."""
    actual = sha256_file(path)
    if actual != expected:
        errors.append(f"{label}: expected {expected[:12]}... got {actual[:12]}...")


def _check_optional_hash(
    errors: list[str],
    label: str,
    path: Path | None,
    expected: str,
) -> None:
    """Require optional artifact paths and compare digests when present."""
    if path is None:
        errors.append(f"{label}: file not provided (--{label.replace('_', '-')})")
        return
    _check_one_hash(errors, label, path, expected)


def check_run(
    manifest_path: Path,
    proxy_path: Path,
    *,
    zeek_path: Path | None = None,
    pcap_path: Path | None = None,
) -> CheckReport:
    """Validate manifest, join, overlaps, and artifact hashes for one run."""
    try:
        manifest = load_manifest(manifest_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return CheckReport(False, (f"manifest: FAIL ({exc})", "FAIL"))
    paths = ArtifactPaths(proxy_log=proxy_path, zeek_logs=zeek_path, pcap=pcap_path)
    return _evaluate_run(manifest, manifest_path, paths)


def _evaluate_run(
    manifest: RunManifest,
    manifest_path: Path,
    paths: ArtifactPaths,
) -> CheckReport:
    """Join, overlap, and hash checks after a valid manifest load."""
    details = [f"manifest: OK ({manifest.run_id})"]
    try:
        records = iter_proxy_records(paths.proxy_log)
        counts = count_join(records, manifest)
    except (OSError, ValueError) as exc:
        details.append(f"proxy: FAIL ({exc})")
        details.append("FAIL")
        return CheckReport(False, tuple(details))
    details.append(
        f"join: ip={manifest.source_ip} matching={counts.matching_ip} "
        f"inside={counts.inside} outside={counts.outside}"
    )
    overlaps = find_ip_window_overlaps(
        manifest,
        load_sibling_manifests(manifest_path, manifest.run_id),
    )
    hash_errors = verify_artifact_hashes(manifest, paths)
    return _verdict(details, counts, overlaps, hash_errors)


def _verdict(
    details: list[str],
    counts: JoinCounts,
    overlaps: list[str],
    hash_errors: list[str],
) -> CheckReport:
    """Assemble PASS/FAIL from join, overlap, and hash results."""
    failed = False
    if counts.outside > 0 or counts.matching_ip == 0:
        reason = "lines outside window" if counts.outside else "no proxy lines for source_ip"
        details.append(f"join: FAIL ({reason})")
        failed = True
    else:
        details.append("join: OK")
    if overlaps:
        details.append(f"overlap: FAIL ({', '.join(overlaps)})")
        failed = True
    else:
        details.append("overlap: OK")
    if hash_errors:
        details.extend(f"hash: FAIL ({err})" for err in hash_errors)
        failed = True
    else:
        details.append("hash: OK")
    details.append("PASS" if not failed else "FAIL")
    return CheckReport(passed=not failed, details=tuple(details))


def format_report(report: CheckReport) -> str:
    """Render a short multi-line report."""
    return "\n".join(report.details) + "\n"
