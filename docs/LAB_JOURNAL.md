# Engineering & Dual-Hat Adversarial Lab Journal — `runtime-watchdog`

## 2026-12-17 — Project Initialization & Repository Architecture
* **Objective:** Build Tool #3 in the neuro-symbolic defense stack (`sec-audit-lab` + `net-db-sentinel` + `runtime-watchdog`), capturing Linux kernel `auditd` syscall execution and socket creation telemetry (`execve`, `bind`, `connect`, `setuid`) into a tamper-evident `SHA-256` hash-chained forensic log (`NIST SP 800-53 AU-9`).
* **Architecture:** Standard PEP 621 `src/runtime_watchdog/` layout with zero external dependencies, strict `SHA-256` policy verification (`NIST SI-7`), and token-compressed anomaly output for local `Ollama` SLM triage.
