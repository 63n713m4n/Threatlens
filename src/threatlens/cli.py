from __future__ import annotations

import argparse
from pathlib import Path

from .engine import analyze_events, load_iocs
from .parser import load_events
from .report import findings_to_json, findings_to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatlens",
        description="Scan structured security logs for IOCs and suspicious activity.",
    )
    parser.add_argument("logfile", help="Path to a JSONL log file.")
    parser.add_argument("--iocs", default="data/iocs.json", help="Path to an IOC definition file.")
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format.",
    )
    parser.add_argument(
        "--brute-force-threshold",
        type=int,
        default=5,
        help="Failed login count that triggers a brute force finding.",
    )
    parser.add_argument(
        "--output",
        help="Optional path to save the report. Prints to stdout when omitted.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    events = load_events(args.logfile)
    iocs = load_iocs(args.iocs)
    findings = analyze_events(events, iocs, brute_force_threshold=args.brute_force_threshold)

    rendered = findings_to_json(findings) if args.format == "json" else findings_to_text(findings)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
