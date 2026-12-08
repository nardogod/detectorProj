"""Tests for pilot join checker (pure helpers + CLI)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from agentdetect.check_run import check_run, count_join, iter_proxy_records, load_manifest
from agentdetect.cli.main import main

FIXTURES = Path(__file__).parent / "fixtures" / "check_run"


def test_check_run_pass() -> None:
    folder = FIXTURES / "ok"
    report = check_run(
        folder / "pilot-ok.json",
        folder / "proxy.jsonl",
        zeek_path=folder / "zeek.logs",
        pcap_path=folder / "capture.pcap",
    )
    assert report.passed
    assert report.details[-1] == "PASS"


def test_check_run_outside_window_fails() -> None:
    folder = FIXTURES / "outside"
    report = check_run(
        folder / "pilot-out.json",
        folder / "proxy.jsonl",
        zeek_path=folder / "zeek.logs",
        pcap_path=folder / "capture.pcap",
    )
    assert not report.passed
    assert any("outside" in line for line in report.details)


def test_check_run_overlap_fails() -> None:
    folder = FIXTURES / "overlap"
    report = check_run(
        folder / "pilot-a.json",
        folder / "proxy.jsonl",
        zeek_path=folder / "zeek.logs",
        pcap_path=folder / "capture.pcap",
    )
    assert not report.passed
    assert any("overlap: FAIL" in line for line in report.details)


def test_check_run_missing_artifact_paths_fails() -> None:
    folder = FIXTURES / "ok"
    report = check_run(folder / "pilot-ok.json", folder / "proxy.jsonl")
    assert not report.passed
    assert any("zeek_logs" in line for line in report.details)


def test_count_join_ignores_other_ips() -> None:
    folder = FIXTURES / "ok"
    manifest = load_manifest(folder / "pilot-ok.json")
    counts = count_join(iter_proxy_records(folder / "proxy.jsonl"), manifest)
    assert counts.matching_ip == 2
    assert counts.inside == 2
    assert counts.outside == 0


def test_bad_ts_request_ms_reports_line(tmp_path: Path) -> None:
    src = FIXTURES / "ok"
    manifest_path = tmp_path / "pilot-ok.json"
    proxy_path = tmp_path / "proxy.jsonl"
    zeek_path = tmp_path / "zeek.logs"
    pcap_path = tmp_path / "capture.pcap"
    shutil.copy(src / "pilot-ok.json", manifest_path)
    shutil.copy(src / "zeek.logs", zeek_path)
    shutil.copy(src / "capture.pcap", pcap_path)
    proxy_path.write_text(
        json.dumps(
            {
                "client_ip": "192.168.56.101",
                "ts_request_ms": "not-an-int",
                "method": "GET",
                "path": "/",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    report = check_run(
        manifest_path,
        proxy_path,
        zeek_path=zeek_path,
        pcap_path=pcap_path,
    )
    assert not report.passed
    assert any("proxy: FAIL (line 1:" in line for line in report.details)
    assert any("ts_request_ms" in line for line in report.details)


def test_cli_check_run_exit_codes() -> None:
    folder = FIXTURES / "ok"
    code = main(
        [
            "check-run",
            str(folder / "pilot-ok.json"),
            str(folder / "proxy.jsonl"),
            "--zeek-logs",
            str(folder / "zeek.logs"),
            "--pcap",
            str(folder / "capture.pcap"),
        ]
    )
    assert code == 0
    bad = FIXTURES / "outside"
    code_bad = main(
        [
            "check-run",
            str(bad / "pilot-out.json"),
            str(bad / "proxy.jsonl"),
            "--zeek-logs",
            str(bad / "zeek.logs"),
            "--pcap",
            str(bad / "capture.pcap"),
        ]
    )
    assert code_bad == 1
