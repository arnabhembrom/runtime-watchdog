# `runtime-watchdog` (v1.0.0)

[![DOI](https://zenodo.org/badge/github/1503088460.svg)](https://doi.org/10.5281/zenodo.25427991)

**Zero-Dependency Linux Kernel `auditd` Syscall Sensor, Cryptographic `SHA-256` Hash-Chained Forensic Logger & Behavior-Based `MITRE ATT&CK` Runtime Detector**

`runtime-watchdog` is **Layer 3** of the neuro-symbolic defense stack (alongside `sec-audit-lab` and `net-db-sentinel`). It ingests synchronous Linux kernel `auditd` syscall telemetry (`execve`, `execveat`, `connect`, `bind`, `setuid`, `openat`, `unlinkat`), binds every normalized record into a tamper-evident `SHA-256` hash-chained forensic ledger (`NIST SP 800-53 AU-9`), and compresses high-volume OS telemetry (`> 96%` reduction) into sanitized, formula-safe alerts for local Small Language Model (`Ollama`) incident triage.

---

## System Architecture

```mermaid
flowchart TD
    A["Linux Kernel auditd<br/>(/var/log/audit/audit.log)"] --> B["audit_parser.py<br/>Bounded Syscall, Hex-Argv &<br/>IPv4/IPv6 SOCKADDR Decoder"]
    P["configs/watchdog_policy.json<br/>+ .sha256 Signature"] --> G["policy_guard.py<br/>NIST SI-7 Constant-Time Verify,<br/>CWE-22/59/367 & NFKC/LLM01 Guard"]
    G --> B
    B --> C["hash_chain.py<br/>Append-Only SHA-256 Ledger<br/>H_n = SHA256(H_{n-1} || event)"]
    B --> D["anomaly_rules.py<br/>MITRE ATT&CK RW-001..RW-006<br/>& CWE-117 Formula Escaping"]
    G --> D
    C --> E["cli.py<br/>Tamper Verification (NIST AU-9)<br/>& Exit Codes (0 / 1 / 2)"]
    D --> E
    E --> F["Token-Compressed JSON / CSV<br/>Local Ollama SLM Triage Ready"]
```

---

## Verification & Live Telemetry Screenshots

### 1. CLI Version & Security Unit Test Suite (`6/6 OK`)
![CLI Version & Unit Tests](docs/images/unit_tests_and_cli.png)

### 2. Live Two-VM Kernel `auditd` Chain Verification (`590` Events) & Tamper Detection (`NIST AU-9`)
![Live Hash Chain & Tamper Guard](docs/images/hash_chain_and_tamper_guard.png)

---

## Behavior-Based Runtime Detection Rules (`RW-001` – `RW-006`)

| Rule ID | Runtime Intrusion Pattern | MITRE ATT&CK | NIST SP 800-53 |
| :--- | :--- | :--- | :--- |
| **`RW-001`** | Execution from `/tmp/`, `/var/tmp/`, `/dev/shm/`, `memfd:`, or outside trusted prefixes | `T1620` / `T1059` | `SI-4` |
| **`RW-002`** | Service/daemon account (`www-data`, `postgres`, `redis`, `nobody`) spawning shell/network tool | `T1059.004` / `T1190` | `AC-6` |
| **`RW-003`** | Non-root privilege escalation (`uid > 0` transitioning to `euid == 0`) | `T1548.001` | `AC-6(5)` |
| **`RW-004`** | Outbound C2 socket `connect()` initiated by shell, interpreter, or untrusted binary | `T1071` / `T1095` | `SC-7` |
| **`RW-005`** | Unauthorized modification/deletion targeting `/etc/passwd`, `/etc/shadow`, `sudoers`, `sshd_config`, or `audit.log` | `T1070.002` / `T1098` | `AU-9` |
| **`RW-006`** | Unexpected kernel listener socket `bind()` (`IPv4` / `IPv6`) | `T1571` / `T1049` | `CM-7` |

---

## Security-by-Design & Compliance Controls

* **Cryptographic Policy & Forensic Ledger Integrity (`NIST SI-7`, `AU-9`, `CWE-353`, `CWE-367`):** Single-read `SHA-256` policy verification with constant-time `hmac.compare_digest` and chained `H_n = SHA256(H_{n-1} || canonical_json)` forensic logging.
* **Path Traversal, Symlink & DoS Prevention (`OWASP CWE-22`, `CWE-59`, `CWE-400`):** Canonical `resolve_contained_path(..., reject_symlink=True)`, `stat.S_ISREG` regular-file enforcement, and hard line/argument ceilings (`MAX_AUDIT_LINES=50,000`, `MAX_EXECVE_ARGS=32`).
* **Adversarial Input & LLM Guardrails (`OWASP LLM01`, `CWE-117`):** Unicode `NFKC` homoglyph normalization, ANSI escape stripping, indirect prompt-injection redaction on hex-decoded `EXECVE` `argv`, and single-quote CSV formula escaping (`=+-@`).

---

## Quick-Start Usage

```bash
# 1. Run automated security & regression unit tests (6/6 OK)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 2. Parse kernel auditd log, update SHA-256 forensic chain, and export alerts
sudo PYTHONPATH=src python3 -m runtime_watchdog.cli \
  --audit-log /var/log/audit/audit.log \
  --chain-out logs/forensic_chain.jsonl \
  --csv-out logs/alerts.csv \
  --json-out logs/summary.json

# 3. Verify cryptographic integrity of the forensic hash chain (NIST AU-9)
PYTHONPATH=src python3 -m runtime_watchdog.cli \
  --verify-chain-only \
  --chain-out logs/forensic_chain.jsonl
```

---

## Author & Attribution

* **Author:** Arnab Hembrom (@arnabhembrom)
* **Project:** Neuro-Symbolic Autonomous Cyber Defense & Purple-Team Research Stack (Layer 3: Host-Runtime Kernel Telemetry)
* **License:** Released under the [MIT License](LICENSE).

---

## Ethical Use & Disclaimer
This software is engineered strictly for authorized defensive monitoring, academic research, and isolated laboratory testing. Operators must ensure explicit written authorization before deploying kernel `auditd` instrumentation on any host.
