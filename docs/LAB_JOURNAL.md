# Engineering & Dual-Hat Adversarial Lab Journal — `runtime-watchdog`

## 2026-12-17 — Project Initialization & Repository Architecture
* **Objective:** Build Tool #3 in the neuro-symbolic defense stack (`sec-audit-lab` + `net-db-sentinel` + `runtime-watchdog`), capturing Linux kernel `auditd` syscall execution and socket creation telemetry (`execve`, `bind`, `connect`, `setuid`) into a tamper-evident `SHA-256` hash-chained forensic log (`NIST SP 800-53 AU-9`).
* **Architecture:** Standard PEP 621 `src/runtime_watchdog/` layout with zero external dependencies, strict `SHA-256` policy verification (`NIST SI-7`), and token-compressed anomaly output for local `Ollama` SLM triage.

---

## 2026-12-18 — Steps 1 & 2: Cryptographic Policy Guard (`policy_guard.py`) & Kernel `auditd` Parser (`audit_parser.py`)
* **Theory & Framework Anchor:** Linux kernel `auditd` syscall interception (`execve`, `connect`, `bind`, `setuid`), cryptographic policy verification (`NIST SP 800-53 SI-7`), path/symlink containment (`OWASP CWE-22`, `CWE-59`), single-read TOCTOU prevention (`CWE-367`), bounded parsing (`CWE-400`), and NFKC + indirect prompt-injection redaction (`OWASP LLM01`, `CWE-117`).
* **Verification:** Verified `watchdog_policy.json` against its 64-character `SHA-256` signature, confirmed NFKC homoglyph + `IGNORE PREVIOUS INSTRUCTIONS` redaction, and verified hex-encoded `EXECVE` `argv` + `SOCKADDR` IPv4/IPv6 decoding (`serial=401` and `serial=402`).
