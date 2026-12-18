"""Behavior-Based Runtime Anomaly Detection Engine (MITRE ATT&CK & NIST SI-4).

Evaluates sanitized `AuditEvent` kernel telemetry against a cryptographically
verified `WatchdogPolicy` to detect six future-proof runtime intrusion patterns
(`RW-001` through `RW-006`) while filtering out routine OS noise (`95%+` token
compression for local Ollama SLM triage) and escaping spreadsheet formula
injection prefixes (`OWASP CWE-117`).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath

from .audit_parser import AuditEvent
from .policy_guard import WatchdogPolicy, sanitize_runtime_text

# Mapping of Linux service daemon UIDs on Debian/Ubuntu systems (NIST AC-6)
_SERVICE_UID_NAMES: dict[int, str] = {
    1: "daemon",
    33: "www-data",
    65534: "nobody",
}

@dataclass(frozen=True)
class RuntimeAlert:
    """High-signal, token-compressed runtime security finding.

    Attributes:
        rule_id: Deterministic detection rule identifier (`RW-001`..`RW-006`).
        severity: Risk level (`CRITICAL`, `HIGH`, or `MEDIUM`).
        mitre_id: Mapped MITRE ATT&CK technique ID.
        nist_id: Mapped NIST SP 800-53 Rev. 5 control ID.
        serial_id: Kernel auditd event sequence ID that triggered the alert.
        timestamp: Unix epoch timestamp string from the audit event.
        uid: Numeric user ID executing the action.
        euid: Effective numeric user ID.
        pid: Process ID.
        exe: Formula-safe sanitized executable binary path.
        summary: Formula-safe, LLM-sanitized concise incident description.
    """

    rule_id: str
    severity: str
    mitre_id: str
    nist_id: str
    serial_id: str
    timestamp: str
    uid: int
    euid: int
    pid: int
    exe: str
    summary: str

def escape_csv_formula(value: str) -> str:
    """Neutralize spreadsheet formula-injection triggers (`=+-@`) (OWASP CWE-117).

    Args:
        value: Sanitized string field destined for CSV or structured export.

    Returns:
        String prefixed with a single quote if it starts with a formula character.
    """
    cleaned = sanitize_runtime_text(value)
    if cleaned and cleaned[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{cleaned}"
    return cleaned

def _binary_basename(exe_path: str) -> str:
    """Extract lowercase executable filename from a POSIX path safely.

    Args:
        exe_path: Executable path string (e.g., `/usr/bin/bash`).

    Returns:
        Lowercase binary basename (e.g., `bash`), or empty string if missing.
    """
    if not exe_path:
        return ""
    return PurePosixPath(exe_path).name.lower()

def evaluate_event(event: AuditEvent, policy: WatchdogPolicy) -> list[RuntimeAlert]:
    """Evaluate a single `AuditEvent` against `WatchdogPolicy` rules `RW-001`..`RW-006`.

    Args:
        event: Normalized, sanitized `AuditEvent` from `audit_parser`.
        policy: Cryptographically verified `WatchdogPolicy` rulebook.

    Returns:
        List of `RuntimeAlert` objects triggered by this event (empty if benign).
    """
    alerts: list[RuntimeAlert] = []
    exe = event.exe
    bin_name = _binary_basename(exe) or event.comm.lower()
    safe_exe = escape_csv_formula(exe or event.comm or "unknown")

    # RW-001: Execution from untrusted temporary/memory paths or outside trusted prefixes
    if event.syscall in ("execve", "execveat") and exe:
        is_suspicious_dir = any(exe.startswith(p) for p in policy.suspicious_exec_prefixes)
        is_trusted_dir = any(exe.startswith(p) for p in policy.trusted_bin_prefixes)
        if is_suspicious_dir or not is_trusted_dir:
            alerts.append(
                RuntimeAlert(
                    rule_id="RW-001",
                    severity="CRITICAL" if is_suspicious_dir else "HIGH",
                    mitre_id="T1620 / T1059",
                    nist_id="SI-4",
                    serial_id=event.serial_id,
                    timestamp=event.timestamp,
                    uid=event.uid,
                    euid=event.euid,
                    pid=event.pid,
                    exe=safe_exe,
                    summary=escape_csv_formula(f"Untrusted binary execution: {exe} ({event.argv})"),
                )
            )

    # RW-002: Service/daemon account spawning an interactive shell or network utility
    if event.syscall in ("execve", "execveat"):
        svc_name = _SERVICE_UID_NAMES.get(event.uid, "")
        if (svc_name in policy.service_accounts_no_shell or event.uid == 33) and (
            bin_name in policy.high_risk_shells
        ):
            alerts.append(
                RuntimeAlert(
                    rule_id="RW-002",
                    severity="CRITICAL",
                    mitre_id="T1059.004 / T1190",
                    nist_id="AC-6",
                    serial_id=event.serial_id,
                    timestamp=event.timestamp,
                    uid=event.uid,
                    euid=event.euid,
                    pid=event.pid,
                    exe=safe_exe,
                    summary=escape_csv_formula(
                        f"Service UID {event.uid} ({svc_name or 'daemon'}) spawned {bin_name}: {event.argv}"
                    ),
                )
            )

    # RW-003: Privilege escalation to root (non-root uid transitioning to euid == 0)
    if event.uid > 0 and event.euid == 0 and event.syscall in ("execve", "execveat", "setuid"):
        alerts.append(
            RuntimeAlert(
                rule_id="RW-003",
                severity="CRITICAL",
                mitre_id="T1548.001",
                nist_id="AC-6(5)",
                serial_id=event.serial_id,
                timestamp=event.timestamp,
                uid=event.uid,
                euid=event.euid,
                pid=event.pid,
                exe=safe_exe,
                summary=escape_csv_formula(
                    f"Privilege escalation uid={event.uid} -> euid=0 via {exe or event.syscall}"
                ),
            )
        )

    # RW-004: Outbound C2 socket connection initiated by shell/interpreter/untrusted binary
    if event.syscall == "connect" and event.remote_addr:
        is_untrusted = bool(exe) and not any(exe.startswith(p) for p in policy.trusted_bin_prefixes)
        if bin_name in policy.high_risk_shells or is_untrusted:
            alerts.append(
                RuntimeAlert(
                    rule_id="RW-004",
                    severity="CRITICAL",
                    mitre_id="T1071 / T1095",
                    nist_id="SC-7",
                    serial_id=event.serial_id,
                    timestamp=event.timestamp,
                    uid=event.uid,
                    euid=event.euid,
                    pid=event.pid,
                    exe=safe_exe,
                    summary=escape_csv_formula(
                        f"Anomalous outbound connect by {bin_name or exe} to {event.remote_addr}"
                    ),
                )
            )

    # RW-005: Unauthorized modification or deletion of sensitive security/audit files
    if event.syscall in ("open", "openat", "unlink", "unlinkat") and event.target_path:
        if any(event.target_path == wp or event.target_path.startswith(wp) for wp in policy.sensitive_watch_paths):
            alerts.append(
                RuntimeAlert(
                    rule_id="RW-005",
                    severity="CRITICAL",
                    mitre_id="T1070.002 / T1098",
                    nist_id="AU-9",
                    serial_id=event.serial_id,
                    timestamp=event.timestamp,
                    uid=event.uid,
                    euid=event.euid,
                    pid=event.pid,
                    exe=safe_exe,
                    summary=escape_csv_formula(
                        f"Sensitive file {event.syscall} targeting {event.target_path}"
                    ),
                )
            )

    # RW-006: Unexpected network listener socket bind() inside kernel (future-proof backdoor catch)
    if event.syscall == "bind" and event.remote_addr:
        alerts.append(
            RuntimeAlert(
                rule_id="RW-006",
                severity="HIGH",
                mitre_id="T1571 / T1049",
                nist_id="CM-7",
                serial_id=event.serial_id,
                timestamp=event.timestamp,
                uid=event.uid,
                euid=event.euid,
                pid=event.pid,
                exe=safe_exe,
                summary=escape_csv_formula(
                    f"Kernel socket bind() on {event.remote_addr} by {bin_name or exe}"
                ),
            )
        )

    return alerts

def evaluate_events(
    events: list[AuditEvent] | tuple[AuditEvent, ...],
    policy: WatchdogPolicy,
) -> list[RuntimeAlert]:
    """Evaluate a sequence of `AuditEvent` records and return all triggered alerts.

    Args:
        events: Normalized `AuditEvent` sequence from `audit_parser`.
        policy: Cryptographically verified `WatchdogPolicy` rulebook.

    Returns:
        Flat list of `RuntimeAlert` objects across all evaluated events.
    """
    all_alerts: list[RuntimeAlert] = []
    for event in events:
        all_alerts.extend(evaluate_event(event, policy))
    return all_alerts
