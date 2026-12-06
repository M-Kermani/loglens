"""Command-line interface: ``loglens access.log --top 10 --json``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from loglens import __version__
from loglens.analyzer import analyze
from loglens.formatter import format_text
from loglens.parser import parse_lines


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or greater")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loglens",
        description="Analyze a web-server access log (Apache/Nginx combined format).",
    )
    parser.add_argument("logfile", help="path to the log file, or '-' to read from stdin")
    parser.add_argument(
        "--top", type=_positive_int, default=5, help="rows in the top lists (default: 5)"
    )
    parser.add_argument(
        "--threshold",
        type=_positive_int,
        default=5,
        help="failed logins (401/403) from one IP before it is flagged (default: 5)",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument(
        "--fail-on-suspicious",
        action="store_true",
        help="exit with code 1 if suspicious IPs are found (useful in scripts/CI)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.logfile == "-":
            entries, malformed = parse_lines(sys.stdin)
        else:
            with open(args.logfile, encoding="utf-8", errors="replace") as handle:
                entries, malformed = parse_lines(handle)
    except OSError as exc:
        print(f"loglens: cannot read '{args.logfile}': {exc.strerror}", file=sys.stderr)
        return 2

    report = analyze(entries, malformed=malformed, top=args.top, threshold=args.threshold)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_text(report, threshold=args.threshold))

    if args.fail_on_suspicious and report.suspicious_ips:
        return 1
    return 0
