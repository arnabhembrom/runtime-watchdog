"""Tamper-Evident SHA-256 Hash-Chained Forensic Audit Logger (NIST SP 800-53 AU-9).

Links sequential `AuditEvent` telemetry records into an append-only JSONL ledger
where each entry's SHA-256 digest binds its canonical payload to the previous
entry's digest (`H_n = SHA256(H_{n-1} || canonical_json)`). Any deletion,
reordering, insertion, or 1-bit modification breaks the chain immediately
(MITRE ATT&CK T1070.002, OWASP CWE-22, CWE-59, CWE-353, CWE-367, CWE-400).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

from .audit_parser import AuditEvent
from .policy_guard import resolve_contained_path

# Deterministic 64-zero Genesis hash seed for sequence 0 (NIST AU-9)
GENESIS_HASH: str = "0" * 64

# Hard memory-safety bounds against log-flood DoS (OWASP CWE-400)
MAX_CHAIN_LINES: int = 100_000
MAX_CHAIN_LINE_BYTES: int = 8192

class ChainTamperError(RuntimeError):
    """Raised when a hash-chained forensic log exhibits tampering or corruption (CWE-353)."""

@dataclass(frozen=True)
class ChainedRecord:
    """Immutable, cryptographically linked forensic audit log entry.

    Attributes:
        seq: Zero-based monotonic sequence index in the forensic chain.
        prev_hash: 64-character lowercase SHA-256 hex digest of entry `seq - 1`.
        event: Canonical dictionary representation of the normalized `AuditEvent`.
        entry_hash: 64-character lowercase SHA-256 hex digest of `prev_hash` + `event`.
    """

    seq: int
    prev_hash: str
    event: dict[str, object]
    entry_hash: str

def _compute_entry_hash(seq: int, prev_hash: str, event_dict: dict[str, object]) -> str:
    """Compute deterministic SHA-256 digest binding sequence, prev_hash, and payload.

    Args:
        seq: Monotonic entry sequence number.
        prev_hash: 64-character hex digest of the preceding chain entry.
        event_dict: Canonical dictionary of `AuditEvent` fields.

    Returns:
        Lowercase 64-character SHA-256 hexadecimal digest.
    """
    canonical_payload = json.dumps(
        {"seq": seq, "prev_hash": prev_hash, "event": event_dict},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical_payload).hexdigest().lower()

def _validate_regular_chain_file(safe_path: Path) -> None:
    """Reject symlinks and non-regular files (FIFOs/device nodes) on chain path (CWE-59).

    Args:
        safe_path: Already path-contained Path object.

    Raises:
        ChainTamperError: If the target exists and is a symlink or non-regular file.
    """
    if safe_path.is_symlink():
        raise ChainTamperError(f"Symlink rejected for forensic chain path: {safe_path}")
    if safe_path.exists() and not stat.S_ISREG(safe_path.stat().st_mode):
        raise ChainTamperError(f"Non-regular file rejected for forensic chain path: {safe_path}")

def verify_hash_chain(chain_path: Path, base_dir: Path) -> tuple[int, str]:
    """Verify full cryptographic integrity of a JSONL forensic chain from Genesis.

    Args:
        chain_path: Path to the JSONL forensic chain file.
        base_dir: Authorized repository/workspace root boundary (CWE-22).

    Returns:
        Tuple of `(verified_record_count, latest_tip_hash)`. Returns `(0, GENESIS_HASH)`
        if the chain file does not exist yet.

    Raises:
        PathContainmentError: If `chain_path` escapes `base_dir` or is a symlink.
        ChainTamperError: If any record has broken sequence numbering, malformed JSON,
            or a mismatched SHA-256 hash link (MITRE T1070.002, CWE-353).
    """
    safe_path = resolve_contained_path(chain_path, base_dir, reject_symlink=True)
    _validate_regular_chain_file(safe_path)
    if not safe_path.exists():
        return 0, GENESIS_HASH

    # Single-read bounded ingestion avoids TOCTOU race conditions (CWE-367, CWE-400)
    raw_lines: list[str] = []
    with safe_path.open("r", encoding="utf-8") as handle:
        for idx, line in enumerate(handle):
            if idx >= MAX_CHAIN_LINES:
                raise ChainTamperError(f"Forensic chain exceeds MAX_CHAIN_LINES ({MAX_CHAIN_LINES})")
            if len(line) > MAX_CHAIN_LINE_BYTES:
                raise ChainTamperError(f"Oversized chain entry at line {idx + 1}")
            stripped = line.strip()
            if stripped:
                raw_lines.append(stripped)

    expected_prev = GENESIS_HASH
    for expected_seq, raw_line in enumerate(raw_lines):
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise ChainTamperError(f"Corrupt JSON at chain seq={expected_seq}: {exc}") from exc

        if not isinstance(record, dict):
            raise ChainTamperError(f"Malformed record type at chain seq={expected_seq}")

        seq = record.get("seq")
        prev_hash = str(record.get("prev_hash", "")).lower()
        event_dict = record.get("event")
        entry_hash = str(record.get("entry_hash", "")).lower()

        if seq != expected_seq or not isinstance(event_dict, dict):
            raise ChainTamperError(f"Sequence or payload tampering at chain seq={expected_seq}")
        if not hmac.compare_digest(prev_hash, expected_prev):
            raise ChainTamperError(f"Broken prev_hash link at chain seq={expected_seq}")

        recomputed = _compute_entry_hash(expected_seq, expected_prev, event_dict)
        if not hmac.compare_digest(entry_hash, recomputed):
            raise ChainTamperError(f"SHA-256 payload mismatch detected at chain seq={expected_seq}")

        expected_prev = entry_hash

    return len(raw_lines), expected_prev

def append_events_to_chain(
    events: list[AuditEvent] | tuple[AuditEvent, ...],
    chain_path: Path,
    base_dir: Path,
) -> tuple[int, str]:
    """Verify existing chain integrity and append new `AuditEvent` records atomically.

    Args:
        events: Sequence of normalized `AuditEvent` objects to append.
        chain_path: Target JSONL forensic chain path inside `base_dir`.
        base_dir: Authorized root directory boundary (CWE-22).

    Returns:
        Tuple of `(total_records_in_chain, new_tip_hash)`.

    Raises:
        PathContainmentError: If `chain_path` escapes `base_dir` or is a symlink.
        ChainTamperError: If pre-append chain verification detects tampering.
    """
    safe_path = resolve_contained_path(chain_path, base_dir, reject_symlink=True)
    _validate_regular_chain_file(safe_path)
    safe_path.parent.mkdir(parents=True, exist_ok=True)

    # Always verify existing chain before appending new records (NIST AU-9)
    current_seq, tip_hash = verify_hash_chain(safe_path, base_dir)
    if not events:
        return current_seq, tip_hash

    serialized_lines: list[str] = []
    for ev in events:
        ev_dict = asdict(ev)
        new_hash = _compute_entry_hash(current_seq, tip_hash, ev_dict)
        chained = ChainedRecord(
            seq=current_seq,
            prev_hash=tip_hash,
            event=ev_dict,
            entry_hash=new_hash,
        )
        serialized_lines.append(json.dumps(asdict(chained), separators=(",", ":"), ensure_ascii=True))
        current_seq += 1
        tip_hash = new_hash

    with safe_path.open("a", encoding="utf-8") as handle:
        for line in serialized_lines:
            handle.write(line + "\n")

    return current_seq, tip_hash
