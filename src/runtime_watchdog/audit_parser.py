"""Linux Kernel `auditd` Syscall, Hex-Argv & Socket Telemetry Parser.

Parses `/var/log/audit/audit.log` (or offline test logs) into normalized,
sanitized `AuditEvent` dataclasses grouped by kernel audit event serial ID.
Safely decodes kernel hex-encoded `EXECVE` arguments and `SOCKADDR` IPv4/IPv6
structures without external dependencies while enforcing strict memory,
regular-file, and symlink guardrails (OWASP CWE-20, CWE-59, CWE-117, CWE-400)
and prompt-injection redaction (OWASP LLM01).
"""

from __future__ import annotations

import re
import socket
import stat
import struct
from dataclasses import dataclass
from pathlib import Path

from .policy_guard import sanitize_runtime_text

# Hard memory-safety ceilings against log-flood DoS (OWASP CWE-400)
MAX_AUDIT_LINE_BYTES: int = 4096
MAX_AUDIT_LINES: int = 50_000
MAX_GROUPED_EVENTS: int = 10_000
MAX_EXECVE_ARGS: int = 32
MAX_HEX_DECODE_CHARS: int = 512

# Matches Linux auditd header: type=<TYPE> msg=audit(<EPOCH>:<SERIAL>): <BODY>
_AUDIT_HEADER_RE = re.compile(
    r"^type=(?P<rtype>[A-Z0-9_]+)\s+msg=audit\((?P<ts>[0-9]+\.[0-9]+):(?P<serial>[0-9]+)\):\s*(?P<body>.*)$"
)

# Matches key=value or key="quoted value" pairs inside auditd record bodies
_KV_RE = re.compile(r'([A-Za-z0-9_]+)=("[^"]*"|\S+)')

# Map common x86_64 Linux syscall numbers to canonical names (MITRE ATT&CK mapping)
_SYSCALL_MAP: dict[str, str] = {
    "59": "execve",
    "322": "execveat",
    "42": "connect",
    "49": "bind",
    "105": "setuid",
    "106": "setgid",
    "2": "open",
    "257": "openat",
    "87": "unlink",
    "263": "unlinkat",
}


@dataclass(frozen=True)
class AuditEvent:
    """Normalized, sanitized Linux kernel auditd event record (NIST AU-3).

    Attributes:
        serial_id: Kernel audit event sequence identifier.
        timestamp: Unix epoch timestamp string from kernel audit header.
        syscall: Canonical syscall name (e.g., 'execve', 'connect', 'bind', 'setuid').
        uid: Numeric user ID executing the syscall.
        euid: Effective numeric user ID (detects SUID/privilege escalation).
        pid: Process ID.
        ppid: Parent process ID.
        comm: Sanitized short command name.
        exe: Sanitized executable binary path.
        argv: Sanitized full command-line argument string.
        remote_addr: Decoded remote/bind IPv4:port or [IPv6]:port from SOCKADDR.
        target_path: Sanitized file path from PATH record if present.
    """

    serial_id: str
    timestamp: str
    syscall: str
    uid: int
    euid: int
    pid: int
    ppid: int
    comm: str
    exe: str
    argv: str
    remote_addr: str
    target_path: str


def _decode_audit_value(raw_val: str) -> str:
    """Decode a quoted string or kernel hex-encoded field safely (CWE-20, LLM01).

    Args:
        raw_val: Raw value token from an auditd key=value pair.

    Returns:
        Sanitized ASCII string safe for logs and downstream LLM triage.
    """
    if raw_val.startswith('"') and raw_val.endswith('"') and len(raw_val) >= 2:
        return sanitize_runtime_text(raw_val[1:-1])
    # Kernel auditd hex-encodes values containing spaces, quotes, or control bytes
    if len(raw_val) >= 2 and len(raw_val) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", raw_val):
        try:
            decoded = bytes.fromhex(raw_val[:MAX_HEX_DECODE_CHARS]).decode("utf-8", errors="replace")
            return sanitize_runtime_text(decoded)
        except ValueError:
            pass
    return sanitize_runtime_text(raw_val)


def _decode_sockaddr(saddr_hex: str) -> str:
    """Decode Linux AF_INET or AF_INET6 `sockaddr` hex payload into `IP:PORT` (CWE-20).

    Args:
        saddr_hex: Hexadecimal `saddr` string from a `type=SOCKADDR` record.

    Returns:
        Formatted `IPv4:PORT` or `[IPv6]:PORT` string, or empty string if unsupported.
    """
    if len(saddr_hex) < 16 or not re.fullmatch(r"[0-9A-Fa-f]+", saddr_hex):
        return ""
    try:
        raw = bytes.fromhex(saddr_hex[:64])
        # Host-endian address family (2 bytes) + network-endian port (2 bytes)
        family = struct.unpack("<H", raw[0:2])[0]
        if family == socket.AF_INET and len(raw) >= 8:
            port = struct.unpack("!H", raw[2:4])[0]
            ip_str = socket.inet_ntoa(raw[4:8])
            return f"{ip_str}:{port}"
        # Linux AF_INET6 == 10 (28-byte sockaddr_in6: family[2], port[2], flow[4], addr[16])
        if family in (10, int(socket.AF_INET6)) and len(raw) >= 24:
            port = struct.unpack("!H", raw[2:4])[0]
            ip6_str = socket.inet_ntop(socket.AF_INET6, raw[8:24])
            return f"[{ip6_str}]:{port}"
        return ""
    except (ValueError, OSError, struct.error):
        return ""


def _safe_int(val: str, default: int = -1) -> int:
    """Convert numeric auditd string field to int safely without raising (CWE-20).

    Args:
        val: Raw string representation of an integer field.
        default: Fallback integer returned on conversion failure.

    Returns:
        Parsed integer or default fallback.
    """
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def parse_audit_lines(lines: list[str] | tuple[str, ...]) -> list[AuditEvent]:
    """Parse raw auditd log lines into grouped, sanitized `AuditEvent` records.

    Args:
        lines: Iterable of raw auditd log lines (capped at MAX_AUDIT_LINES; CWE-400).

    Returns:
        Chronologically ordered list of normalized `AuditEvent` objects.
    """
    grouped: dict[str, dict[str, object]] = {}
    for idx, raw_line in enumerate(lines):
        # Enforce hard line-count and line-length bounds against log-flood DoS (CWE-400)
        if idx >= MAX_AUDIT_LINES:
            break
        line = raw_line[:MAX_AUDIT_LINE_BYTES].strip()
        if not line:
            continue
        match = _AUDIT_HEADER_RE.match(line)
        if not match:
            continue
        rtype, ts, serial, body = match.group("rtype", "ts", "serial", "body")
        if serial not in grouped and len(grouped) >= MAX_GROUPED_EVENTS:
            break
        entry = grouped.setdefault(
            serial,
            {
                "timestamp": ts,
                "syscall": "unknown",
                "uid": -1,
                "euid": -1,
                "pid": -1,
                "ppid": -1,
                "comm": "",
                "exe": "",
                "args": {},
                "remote_addr": "",
                "target_path": "",
            },
        )
        kv = dict(_KV_RE.findall(body))
        if rtype == "SYSCALL":
            sc_num = kv.get("syscall", "")
            entry["syscall"] = _SYSCALL_MAP.get(sc_num, f"syscall_{sc_num}")
            entry["uid"] = _safe_int(kv.get("uid", "-1"))
            entry["euid"] = _safe_int(kv.get("euid", "-1"))
            entry["pid"] = _safe_int(kv.get("pid", "-1"))
            entry["ppid"] = _safe_int(kv.get("ppid", "-1"))
            if "comm" in kv:
                entry["comm"] = _decode_audit_value(kv["comm"])
            if "exe" in kv:
                entry["exe"] = _decode_audit_value(kv["exe"])
        elif rtype == "EXECVE":
            args_map: dict[int, str] = entry["args"]  # type: ignore[assignment]
            for k, v in kv.items():
                if k.startswith("a") and k[1:].isdigit() and len(args_map) < MAX_EXECVE_ARGS:
                    args_map[int(k[1:])] = _decode_audit_value(v)
        elif rtype == "SOCKADDR" and "saddr" in kv:
            decoded_addr = _decode_sockaddr(kv["saddr"])
            if decoded_addr:
                entry["remote_addr"] = decoded_addr
        elif rtype == "PATH" and "name" in kv:
            # Prefer actual target path over parent directory (nametype != PARENT)
            if kv.get("nametype") != "PARENT" and not entry["target_path"]:
                entry["target_path"] = _decode_audit_value(kv["name"])

    events: list[AuditEvent] = []
    for serial, item in grouped.items():
        args_dict: dict[int, str] = item["args"]  # type: ignore[assignment]
        full_argv = sanitize_runtime_text(" ".join(args_dict[i] for i in sorted(args_dict)))
        events.append(
            AuditEvent(
                serial_id=serial,
                timestamp=str(item["timestamp"]),
                syscall=str(item["syscall"]),
                uid=int(item["uid"]),  # type: ignore[arg-type]
                euid=int(item["euid"]),  # type: ignore[arg-type]
                pid=int(item["pid"]),  # type: ignore[arg-type]
                ppid=int(item["ppid"]),  # type: ignore[arg-type]
                comm=str(item["comm"]),
                exe=str(item["exe"]),
                argv=full_argv,
                remote_addr=str(item["remote_addr"]),
                target_path=str(item["target_path"]),
            )
        )
    return events


def parse_audit_file(log_path: Path) -> list[AuditEvent]:
    """Read and parse a bounded slice of a regular `auditd` log file safely.

    Args:
        log_path: Path to `/var/log/audit/audit.log` or an offline sample log.

    Returns:
        List of parsed `AuditEvent` records.

    Raises:
        ValueError: If log_path is a symlink or non-regular file (FIFO/device; CWE-59).
        FileNotFoundError: If log_path does not exist.
    """
    # Reject symlinks and non-regular files (FIFOs/device nodes) before reading (CWE-59)
    if log_path.is_symlink():
        raise ValueError(f"Symlink rejected for audit log path: {log_path}")
    if not log_path.exists():
        raise FileNotFoundError(f"Audit log file not found: {log_path}")
    if not stat.S_ISREG(log_path.stat().st_mode):
        raise ValueError(f"Non-regular file rejected for audit log path: {log_path}")

    bounded_lines: list[str] = []
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle):
            if idx >= MAX_AUDIT_LINES:
                break
            bounded_lines.append(line[:MAX_AUDIT_LINE_BYTES])
    return parse_audit_lines(bounded_lines)
