"""Cryptographic Policy Verifier, Path Containment & Argument Sanitizer.

Enforces integrity checks on the runtime detection rulebook (NIST SP 800-53 SI-7),
prevents path-traversal and symlink attacks (OWASP CWE-22, CWE-59), validates
policy schema types (CWE-20), and neutralizes Unicode homoglyph / indirect LLM
prompt injections and log-forging characters in process arguments (LLM01, CWE-117).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

# Bounded ceiling for untrusted command-line arguments (prevents memory exhaustion; CWE-400)
MAX_ARGV_LEN: int = 256

# Regex patterns targeting indirect prompt-injection phrases inside process argv (OWASP LLM01)
_INJECTION_RE = re.compile(
    r"(ignore\s+previous\s+instructions|system\s+override|disregard\s+rules|approve\s+all|mark\s+as\s+pass)",
    re.IGNORECASE,
)

# Strict 64-character lowercase hexadecimal SHA-256 format check (CWE-20)
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

class PolicyIntegrityError(RuntimeError):
    """Raised when watchdog_policy.json fails SHA-256 or schema verification (CWE-353)."""

class PathContainmentError(ValueError):
    """Raised when a file path escapes base_dir or uses an unsafe symlink (CWE-22, CWE-59)."""

@dataclass(frozen=True)
class WatchdogPolicy:
    """Immutable, verified runtime detection rulebook.

    Attributes:
        policy_version: Semantic version string of the rulebook.
        host_scope: Authorized lab hostname identifier.
        trusted_bin_prefixes: Tuple of approved system binary directory prefixes.
        suspicious_exec_prefixes: Tuple of untrusted temporary/memory execution prefixes.
        high_risk_shells: Tuple of interpreter and network-utility binary names.
        service_accounts_no_shell: Tuple of daemon accounts forbidden from spawning shells.
        sensitive_watch_paths: Tuple of critical security files monitored for tampering.
    """

    policy_version: str
    host_scope: str
    trusted_bin_prefixes: tuple[str, ...]
    suspicious_exec_prefixes: tuple[str, ...]
    high_risk_shells: tuple[str, ...]
    service_accounts_no_shell: tuple[str, ...]
    sensitive_watch_paths: tuple[str, ...]

def resolve_contained_path(target_path: Path, base_dir: Path, reject_symlink: bool = True) -> Path:
    """Resolve a path and verify it stays strictly inside base_dir (CWE-22, CWE-59).

    Args:
        target_path: Candidate file or directory path to validate.
        base_dir: Authorized root directory boundary.
        reject_symlink: If True, reject symbolic links to prevent symlink redirection.

    Returns:
        Canonical resolved Path guaranteed to reside within base_dir.

    Raises:
        PathContainmentError: If target_path is a symlink or resolves outside base_dir.
    """
    if reject_symlink and target_path.is_symlink():
        raise PathContainmentError(f"Symlink rejected for security-sensitive file: '{target_path}'")
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise PathContainmentError(
            f"Path traversal blocked: '{resolved_target}' escapes '{resolved_base}'"
        ) from exc
    return resolved_target

def sanitize_runtime_text(raw_text: str, max_len: int = MAX_ARGV_LEN) -> str:
    """Neutralize Unicode homoglyphs, ANSI escapes, delimiters & prompt injections.

    Args:
        raw_text: Untrusted string from kernel auditd exe/argv/comm fields.
        max_len: Maximum allowed output string length (clamped to 1..1024).

    Returns:
        Single-line, delimiter-safe, injection-redacted ASCII string.
    """
    if not raw_text:
        return ""
    bounded_len = max(1, min(int(max_len), 1024))
    # Normalize Unicode NFKC first to collapse fullwidth homoglyphs (OWASP LLM01)
    normalized = unicodedata.normalize("NFKC", raw_text)
    # Strip ANSI escape sequences and non-printable ASCII control bytes (CWE-117)
    no_ansi = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", normalized)
    printable = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in no_ansi)
    # Replace CSV/log delimiters so structured fields cannot be forged
    delim_safe = printable.replace(",", ";").replace("|", ";").strip()
    # Redact indirect LLM prompt-injection directives
    redacted = _INJECTION_RE.sub("[REDACTED_INJECTION]", delim_safe)
    return redacted[:bounded_len]

def verify_and_load_policy(
    policy_path: Path,
    digest_path: Path,
    base_dir: Path,
) -> WatchdogPolicy:
    """Verify SHA-256 signature and schema of watchdog_policy.json (NIST SI-7, CWE-20).

    Args:
        policy_path: Path to watchdog_policy.json.
        digest_path: Path to companion .sha256 hex digest file.
        base_dir: Authorized repository root boundary.

    Returns:
        Validated WatchdogPolicy dataclass instance.

    Raises:
        PathContainmentError: If either file is a symlink or escapes base_dir.
        FileNotFoundError: If policy or digest file is missing.
        PolicyIntegrityError: If SHA-256 digest or JSON schema fails validation.
    """
    safe_policy = resolve_contained_path(policy_path, base_dir, reject_symlink=True)
    safe_digest = resolve_contained_path(digest_path, base_dir, reject_symlink=True)
    if not safe_policy.is_file() or not safe_digest.is_file():
        raise FileNotFoundError("Missing watchdog policy or companion .sha256 digest file")

    expected_hex = safe_digest.read_text(encoding="utf-8").strip().lower()
    if not _HEX_SHA256_RE.match(expected_hex):
        raise PolicyIntegrityError("Malformed SHA-256 digest format in companion file")

    actual_hex = hashlib.sha256(safe_policy.read_bytes()).hexdigest().lower()
    # Constant-time digest comparison prevents timing side-channels (NIST SI-7)
    if not hmac.compare_digest(expected_hex, actual_hex):
        raise PolicyIntegrityError(
            f"SHA-256 mismatch on watchdog policy (expected {expected_hex}, got {actual_hex})"
        )

    try:
        data = json.loads(safe_policy.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyIntegrityError(f"Corrupt JSON in watchdog policy: {exc}") from exc

    required_lists = (
        "trusted_bin_prefixes",
        "suspicious_exec_prefixes",
        "high_risk_shells",
        "service_accounts_no_shell",
        "sensitive_watch_paths",
    )
    if not isinstance(data, dict) or any(not isinstance(data.get(k), list) for k in required_lists):
        raise PolicyIntegrityError("Invalid schema in watchdog policy JSON")

    return WatchdogPolicy(
        policy_version=sanitize_runtime_text(str(data.get("policy_version", "")), 32),
        host_scope=sanitize_runtime_text(str(data.get("host_scope", "")), 64),
        trusted_bin_prefixes=tuple(str(x) for x in data["trusted_bin_prefixes"]),
        suspicious_exec_prefixes=tuple(str(x) for x in data["suspicious_exec_prefixes"]),
        high_risk_shells=tuple(str(x) for x in data["high_risk_shells"]),
        service_accounts_no_shell=tuple(str(x) for x in data["service_accounts_no_shell"]),
        sensitive_watch_paths=tuple(str(x) for x in data["sensitive_watch_paths"]),
    )
