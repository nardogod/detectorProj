"""Thin CLI: agentdetect check-run <manifest.json> <proxy.jsonl>."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from agentdetect.check_run import check_run, format_report


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(prog="agentdetect")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check-run", help="Validate pilot join for one run")
    check.add_argument("manifest", type=Path, help="Path to run manifest JSON")
    check.add_argument("proxy", type=Path, help="Path to proxy JSONL")
    check.add_argument("--zeek-logs", type=Path, default=None, help="Zeek log artifact file")
    check.add_argument("--pcap", type=Path, default=None, help="pcap artifact file")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse args, run the check, print the report, return exit code."""
    args = build_parser().parse_args(argv)
    if args.command != "check-run":
        return 2
    report = check_run(
        args.manifest,
        args.proxy,
        zeek_path=args.zeek_logs,
        pcap_path=args.pcap,
    )
    sys.stdout.write(format_report(report))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
