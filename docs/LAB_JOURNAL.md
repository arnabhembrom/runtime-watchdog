# Engineering & Dual-Hat Adversarial Lab Journal — `runtime-watchdog`

## 2026-12-17 — Project Initialization & Repository Architecture
* **Objective:** Build Tool #3 in the neuro-symbolic defense stack (`sec-audit-lab` + `net-db-sentinel` + `runtime-watchdog`), capturing Linux kernel `auditd` syscall execution and socket creation telemetry (`execve`, `bind`, `connect`, `setuid`) into a tamper-evident `SHA-256` hash-chained forensic log (`NIST SP 800-53 AU-9`).
* **Architecture:** Standard PEP 621 `src/runtime_watchdog/` layout with zero external dependencies, strict `SHA-256` policy verification (`NIST SI-7`), and token-compressed anomaly output for local `Ollama` SLM triage.

---

## 2026-12-18 — Steps 1 & 2: Cryptographic Policy Guard (`policy_guard.py`) & Kernel `auditd` Parser (`audit_parser.py`)
* **Theory & Framework Anchor:** Linux kernel `auditd` syscall interception (`execve`, `connect`, `bind`, `setuid`), cryptographic policy verification (`NIST SP 800-53 SI-7`), path/symlink containment (`OWASP CWE-22`, `CWE-59`), single-read TOCTOU prevention (`CWE-367`), bounded parsing (`CWE-400`), and NFKC + indirect prompt-injection redaction (`OWASP LLM01`, `CWE-117`).
* **Verification:** Verified `watchdog_policy.json` against its 64-character `SHA-256` signature, confirmed NFKC homoglyph + `IGNORE PREVIOUS INSTRUCTIONS` redaction, and verified hex-encoded `EXECVE` `argv` + `SOCKADDR` IPv4/IPv6 decoding (`serial=401` and `serial=402`).

---

## 2026-12-18 — Step 3: Tamper-Evident SHA-256 Hash-Chained Forensic Log (`hash_chain.py`)
* **Theory & Framework Anchor:** Implemented cryptographic append-only hash chaining (`H_n = SHA256(H_{n-1} || canonical_json)`, `NIST SP 800-53 AU-9`, `SI-7`), constant-time digest verification (`hmac.compare_digest`), single-read TOCTOU prevention (`CWE-367`), symlink/regular-file enforcement (`CWE-22`, `CWE-59`), and bounded line caps (`CWE-400`).
* **Dual-Hat Verification:** Confirmed clean 3-entry chain verification (`verify_hash_chain`) and simulated a Black Hat 1-word log edit (`bash` $\rightarrow$ `dash` at `seq=1`), triggering `ChainTamperError` immediately (`MITRE T1070.002`, `CWE-353`).

---

## 2026-12-18 — Step 4: Behavior-Based Runtime Anomaly Rules (`anomaly_rules.py`)
* **Theory & Framework Anchor:** Implemented deterministic runtime detection rules `RW-001` through `RW-006` mapped to `MITRE ATT&CK` (`T1620`, `T1059.004`, `T1548.001`, `T1071`, `T1070.002`, `T1571`) and `NIST SP 800-53` (`SI-4`, `AC-6`, `SC-7`, `AU-9`, `CM-7`), with spreadsheet formula-injection neutralization (`OWASP CWE-117`).
* **Verification:** Compressed 4 simulated kernel events down to 3 high-signal alerts (`RW-001` untrusted `/tmp/payload`, `RW-004` outbound `nc` connect, and `RW-005` `audit.log` deletion) while filtering out benign `/usr/bin/ls` execution.

---

## 2026-12-19 — Step 5: Unified CLI (`cli.py`) & Live Two-VM Kernel `auditd` Dual-Hat Verification (`seclab01`)
* **Live Testbed Execution:** Deployed `runtime-watchdog` to `seclab01` (`192.168.56.20`), enabled Linux `auditd` (`-S connect,bind,execve -F key=runtime_watchdog`), and parsed **228 live kernel events** into a 228-entry `SHA-256` hash-chained forensic ledger (`tip=17c0736fee5450ab...`).
* **Real-World Calibration Finding:** Live kernel telemetry revealed Ubuntu's Rust `uutils-coreutils` binaries executing from `/usr/lib/cargo/bin/coreutils/`, leading to adding `/usr/lib/cargo/bin/` to `trusted_bin_prefixes` in `watchdog_policy.json` (and re-signing `watchdog_policy.sha256`) to eliminate false positives while preserving `[RW-003] CRITICAL` privilege escalation (`uid=1000 -> euid=0`) and `/tmp` execution detection.

---

## 2026-12-19 — Step 5 & Empirical Research Discovery: Ubuntu Rust `uutils-coreutils` Kernel Execution Paths (`seclab01`)
* **Live Testbed Execution:** Deployed `runtime-watchdog` to `seclab01` (`192.168.56.20`), enabled Linux `auditd` (`-S connect,bind,execve -F key=runtime_watchdog`), and parsed **228 live kernel events** into a verified `228`-entry `SHA-256` hash-chained forensic ledger (`tip=17c0736fee5450ab...`).
* **Empirical Research Discovery (Rust Coreutils False-Positive Calibration):** Live kernel `auditd` (`exe=`) telemetry on modern Ubuntu revealed that standard utilities (`ls`, `cat`, `chmod`, `sudo`) resolve directly to `/usr/lib/cargo/bin/coreutils/*` and `/usr/lib/cargo/bin/sudo` rather than `/usr/bin/` or `/bin/`. Naive POSIX path allowlists produced an **87.5% false-positive rate (7/8 alerts)** on routine OS execution. Updating `trusted_bin_prefixes` in `watchdog_policy.json` to include `/usr/lib/cargo/bin/` (and re-signing `watchdog_policy.sha256`) eliminated all false positives with zero sensor code modifications while preserving `[RW-003] CRITICAL` privilege escalation (`uid=1000 -> euid=0`) and `/tmp` execution detection.
