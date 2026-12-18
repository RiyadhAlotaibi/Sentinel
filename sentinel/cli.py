# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Command line interface: sentinel scan | ingest | serve | demo."""

from __future__ import annotations

import argparse
import json
import os
import sys

from sentinel import __version__
from sentinel.detection import detect
from sentinel.models import Severity
from sentinel.parsers import PARSERS, parse_file

COLORS = {"critical": "\033[1;31m", "high": "\033[33m", "medium": "\033[93m", "low": "\033[36m"}
RESET = "\033[0m"


def _color(text: str, severity: str) -> str:
    if not sys.stdout.isatty() or os.getenv("NO_COLOR"):
        return text
    return f"{COLORS.get(severity, '')}{text}{RESET}"


def _load(paths: list[str], fmt: str):
    events = []
    for path in paths:
        detected, parsed = parse_file(path, fmt)
        print(f"  {path}: {len(parsed)} events ({detected or 'unrecognized format'})", file=sys.stderr)
        events.extend(parsed)
    return events


def cmd_scan(args: argparse.Namespace) -> int:
    events = _load(args.files, args.format)
    alerts = [a for a in detect(events, use_ml=not args.no_ml) if a.severity.rank >= Severity(args.min_severity).rank]
    if args.json:
        print(json.dumps([a.to_dict() for a in alerts], indent=2))
        return 1 if alerts else 0

    print(f"\nSentinel {__version__}: {len(events)} events, {len(alerts)} alerts\n")
    for alert in alerts:
        tag = f"[{alert.severity.value.upper():8}]"
        source = alert.src_ip or alert.user or "-"
        ml = " (ML)" if alert.detector == "ml" else ""
        print(f"{_color(tag, alert.severity.value)} {alert.title}{ml}  {source}  {alert.mitre or ''}")
        print(f"           {alert.description}")
    if not alerts:
        print("No threats found.")
    return 1 if any(a.severity.rank >= Severity.HIGH.rank for a in alerts) else 0


def cmd_ingest(args: argparse.Namespace) -> int:
    from sentinel.storage import Store

    store = Store(args.db)
    for path in args.files:
        _, events = parse_file(path, args.format)
        alerts = detect(events, use_ml=not args.no_ml)
        store.add_events(events)
        new = store.add_alerts(alerts)
        print(f"{path}: {len(events)} events, {len(alerts)} alerts ({len(new)} new)")
    store.close()
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from sentinel.api import create_app

    uvicorn.run(create_app(args.db), host=args.host, port=args.port)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from sentinel.demo import generate

    for path in generate(args.out):
        print(f"wrote {path}")
    print(f"\nTry: sentinel scan {args.out}/auth.log {args.out}/access.log {args.out}/security.jsonl")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel", description="AI-assisted threat detection for system and web logs.")
    parser.add_argument("--version", action="version", version=f"sentinel {__version__}, (c) 2026 Riyadh Alotaibi, MIT License")
    sub = parser.add_subparsers(dest="command", required=True)
    formats = ["auto", *PARSERS]

    scan = sub.add_parser("scan", help="Analyze log files and print alerts")
    scan.add_argument("files", nargs="+")
    scan.add_argument("--format", choices=formats, default="auto")
    scan.add_argument("--min-severity", choices=[s.value for s in Severity], default="low")
    scan.add_argument("--no-ml", action="store_true", help="Disable the anomaly detection model")
    scan.add_argument("--json", action="store_true", help="Print alerts as JSON")
    scan.set_defaults(func=cmd_scan)

    ingest = sub.add_parser("ingest", help="Analyze log files and store results for the dashboard")
    ingest.add_argument("files", nargs="+")
    ingest.add_argument("--format", choices=formats, default="auto")
    ingest.add_argument("--db", default=os.getenv("SENTINEL_DB", "sentinel.db"))
    ingest.add_argument("--no-ml", action="store_true")
    ingest.set_defaults(func=cmd_ingest)

    serve = sub.add_parser("serve", help="Start the API and dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--db", default=os.getenv("SENTINEL_DB", "sentinel.db"))
    serve.set_defaults(func=cmd_serve)

    demo = sub.add_parser("demo", help="Generate sample logs that contain attacks")
    demo.add_argument("--out", default="samples")
    demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
