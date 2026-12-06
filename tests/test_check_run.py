"""Tests for pilot join checker (pure helpers + CLI)."""

from __future__ import annotations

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
