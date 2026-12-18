"""CLI Entrypoint for `runtime-watchdog` Kernel Audit & Forensic Chain Sensor.

Orchestrates cryptographic policy verification (`policy_guard`), bounded Linux
`auditd` syscall parsing (`audit_parser`), SHA-256 hash-chained forensic logging
(`hash_chain`, NIST SP 800-53 AU-9), behavior-based MITRE ATT&CK anomaly detection
(`anomaly_rules`), and token-compressed CSV/JSON export for local Ollama SLM triage.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __author__, __version__
from .anomaly_rules import RuntimeAlert, evaluate_events
from .audit_parser import parse_audit_file
from .hash_chain import ChainTamperError, append_events_to_chain, verify_hash_chain
from .policy_guard import (
    PathContainmentError,
    PolicyIntegrityError,
    resolve_contained_path,
    verify_and_load_policy,
)

def _write_csv_alerts(alerts: list[RuntimeAlert], csv_path: Path, base_dir: Path) -> Path:
    """Write formula-safe `RuntimeAlert` findings to a contained CSV file (CWE-22, CWE-117).

    Args:
        alerts: Sequence of high-signal `RuntimeAlert` objects.
        csv_path: Target CSV output file path inside `base_dir`.
        base_dir: Authorized root directory boundary.

    Returns:
        Canonical resolved Path of the written CSV report.

    Raises:
        PathContainmentError: If `csv_path` escapes `base_dir` or is a symlink.
    """
    safe_csv = resolve_contained_path(csv_path, base_dir, reject_symlink=True)
    safe_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "rule_id",
        "severity",
        "mitre_id",
        "nist_id",
        "serial_id",
        "timestamp",
        "uid",
        "euid",
        "pid",
        "exe",
        "summary",
    ]
    with safe_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            writer.writerow(asdict(alert))
    return safe_csv

def _write_json_summary(
    alerts: list[RuntimeAlert],
    total_events: int,
    chain_count: int,
    tip_hash: str,
    host_scope: str,
    json_path: Path,
    base_dir: Path,
) -> Path:
    """Write token-compressed JSON incident summary for local Ollama SLM triage (CWE-22).

    Args:
        alerts: Triggered `RuntimeAlert` records.
        total_events: Total normalized kernel `AuditEvent` records parsed.
        chain_count: Total verified entries currently in the SHA-256 hash chain.
        tip_hash: Latest 64-character SHA-256 tip digest of the forensic chain.
        host_scope: Verified target host scope from `WatchdogPolicy`.
        json_path: Target JSON output file path inside `base_dir`.
        base_dir: Authorized root directory boundary.

    Returns:
        Canonical resolved Path of the written JSON summary.

    Raises:
        PathContainmentError: If `json_path` escapes `base_dir` or is a symlink.
    """
    safe_json = resolve_contained_path(json_path, base_dir, reject_symlink=True)
    safe_json.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": "runtime-watchdog",
        "version": __version__,
        "host_scope": host_scope,
        "total_events_parsed": total_events,
        "alerts_triggered": len(alerts),
        "forensic_chain": {
            "verified_entries": chain_count,
            "tip_sha256": tip_hash,
        },
        "alerts": [asdict(a) for a in alerts],
    }
    safe_json.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return safe_json

def build_arg_parser() -> argparse.ArgumentParser:
    """Build hardened CLI argument parser for `runtime-watchdog`.

    Returns:
        Configured `argparse.ArgumentParser` instance.
    """
    parser = argparse.ArgumentParser(
        prog="runtime-watchdog",
        description="Linux kernel auditd syscall sensor with SHA-256 hash-chained forensic logging.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"runtime-watchdog v{__version__} | Author: {__author__} | Authorized Use Only",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=Path("/var/log/audit/audit.log"),
        help="Path to kernel auditd log file (default: /var/log/audit/audit.log)",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=Path("configs/watchdog_policy.json"),
        help="Path to signed watchdog policy JSON (default: configs/watchdog_policy.json)",
    )
    parser.add_argument(
        "--digest",
        type=Path,
        default=Path("configs/watchdog_policy.sha256"),
        help="Path to companion SHA-256 digest file (default: configs/watchdog_policy.sha256)",
    )
    parser.add_argument(
        "--chain-out",
        type=Path,
        default=Path("logs/forensic_chain.jsonl"),
        help="Path to SHA-256 hash-chained JSONL ledger (default: logs/forensic_chain.jsonl)",
    )
    parser.add_argument(
        "--verify-chain-only",
        action="store_true",
        help="Verify existing forensic hash chain integrity without ingesting new events",
    )
    parser.add_argument(
        "--csv-out",
        type=Path,
        default=None,
        help="Optional output CSV path inside workspace for formula-safe alerts",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional output JSON path inside workspace for token-compressed SLM summary",
    )
    return parser

def main(argv: list[str] | None = None) -> int:
    """Execute `runtime-watchdog` audit pipeline and return structured exit status.

    Args:
        argv: Optional CLI argument list (defaults to `sys.argv[1:]`).

    Returns:
        Exit code `0` (clean), `1` (anomalies detected), or `2` (integrity/tamper error).
    """
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    base_dir = Path.cwd().resolve()

    print(f"runtime-watchdog v{__version__} | Author: {__author__} | Authorized Use Only")
    try:
        policy = verify_and_load_policy(args.policy, args.digest, base_dir)
        if args.verify_chain_only:
            count, tip = verify_hash_chain(args.chain_out, base_dir)
            print(f"[CHAIN OK] Verified {count} chained forensic entries | tip={tip[:16]}...")
            return 0

        events = parse_audit_file(args.audit_log)
        chain_count, tip_hash = append_events_to_chain(events, args.chain_out, base_dir)
        alerts = evaluate_events(events, policy)

        print(
            f"[SUMMARY] Host={policy.host_scope} | EventsParsed={len(events)} | "
            f"Alerts={len(alerts)} | ChainEntries={chain_count} | Tip={tip_hash[:16]}..."
        )
        for alert in alerts:
            print(
                f"  [{alert.rule_id}] {alert.severity} ({alert.mitre_id} / {alert.nist_id}) "
                f"pid={alert.pid} uid={alert.uid} -> {alert.summary}"
            )

        if args.csv_out is not None:
            saved_csv = _write_csv_alerts(alerts, args.csv_out, base_dir)
            print(f"[EXPORT] CSV alerts written to {saved_csv.relative_to(base_dir)}")
        if args.json_out is not None:
            saved_json = _write_json_summary(
                alerts, len(events), chain_count, tip_hash, policy.host_scope, args.json_out, base_dir
            )
            print(f"[EXPORT] JSON summary written to {saved_json.relative_to(base_dir)}")

        return 1 if alerts else 0

    except (PolicyIntegrityError, ChainTamperError, PathContainmentError) as sec_exc:
        print(f"[BLOCKED/TAMPER] {sec_exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError, OSError) as io_exc:
        print(f"[ERROR] {io_exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
