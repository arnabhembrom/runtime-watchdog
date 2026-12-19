# Security Engineering & Dual-Hat Evaluation Methodology — `runtime-watchdog`

## 1. Threat Model & Kernel Telemetry Architecture
`runtime-watchdog` provides Layer 3 host-runtime visibility in the neuro-symbolic defense stack (`sec-audit-lab` + `net-db-sentinel` + `runtime-watchdog`). Rather than polling user-space `/proc` snapshots (which miss sub-second reverse shells and ephemeral socket connects), the sensor ingests synchronous Linux kernel `auditd` syscall records (`execve`, `execveat`, `connect`, `bind`, `setuid`, `openat`, `unlinkat`).

## 2. Cryptographic Integrity & Guardrails
* **Signed Rulebook (`NIST SP 800-53 SI-7`):** `configs/watchdog_policy.json` is verified via constant-time `hmac.compare_digest` against `configs/watchdog_policy.sha256` using a single-read buffer (`CWE-367` TOCTOU prevention) with strict symlink and path containment (`CWE-22`, `CWE-59`).
* **Hash-Chained Forensic Ledger (`NIST SP 800-53 AU-9`):** Each normalized `AuditEvent` is appended to a JSONL ledger where `H_n = SHA256(H_{n-1} || canonical_json)`. Any deletion, insertion, or 1-bit modification invalidates all subsequent links (`MITRE ATT&CK T1070.002`, `CWE-353`).
* **Adversarial Input & LLM Guardrails (`OWASP LLM01`, `CWE-117`, `CWE-400`):** Hex-encoded `EXECVE` arguments are bounded (`MAX_EXECVE_ARGS=32`, `MAX_ARGV_LEN=256`), NFKC-normalized against Unicode homoglyphs, stripped of ANSI escapes, redacted for indirect prompt injections, and single-quote escaped against CSV formula injection.

## 3. Dual-Hat Validation Protocol
Every module was validated inside an isolated VirtualBox Host-Only lab (`192.168.56.0/24`) using paired Ethical (clean baseline & chain verification) and Black Hat (untrusted `/tmp` execution, outbound socket connect, prompt-injected hex `argv`, and 1-byte chain tampering) simulations.
