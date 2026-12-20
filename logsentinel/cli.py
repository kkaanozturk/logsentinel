from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from logsentinel.blocklist import export_ufw_commands, export_windows_netsh
from logsentinel.detector import detect_anomalies
from logsentinel.parsers.ssh_auth import parse_auth_lines
from logsentinel.parsers.web_access import parse_web_lines
from logsentinel.parsers.win_event import parse_windows_events


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="logsentinel", description="Cross-platform log anomaly detector")
    p.add_argument("logfile", type=Path, help="Path to auth.log, access.log, or exported Windows event log")
    p.add_argument("--type", choices=["ssh", "web", "windows"], required=True)
    p.add_argument("--threshold", type=int, default=5)
    p.add_argument("--format", choices=["table", "json", "ufw", "netsh"], default="table")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    lines = args.logfile.read_text(encoding="utf-8", errors="ignore").splitlines()
    if args.type == "ssh":
        events = parse_auth_lines(lines)
        alerts = detect_anomalies(events, ssh_threshold=args.threshold)
    elif args.type == "web":
        events = parse_web_lines(lines)
        alerts = detect_anomalies(events, web_threshold=args.threshold)
    else:
        events = parse_windows_events(lines)
        alerts = detect_anomalies(events, win_threshold=args.threshold)

    if args.format == "json":
        sys.stdout.write(json.dumps([a.to_dict() for a in alerts], indent=2) + "\n")
    elif args.format == "ufw":
        sys.stdout.write(export_ufw_commands(alerts))
    elif args.format == "netsh":
        sys.stdout.write(export_windows_netsh(alerts))
    else:
        for a in alerts:
            sys.stdout.write(f"[{a.severity}] {a.rule} | {a.ip} ({a.count}x) - {a.detail}\n")
    return 1 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
