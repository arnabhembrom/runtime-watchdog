# Empirical Benchmarks & Calibration Findings — `runtime-watchdog` v1.0.0

## 1. Live Two-VM Kernel `auditd` Telemetry (`seclab01` — `192.168.56.20`)
* **Kernel Syscall Rule:** `-a always,exit -F arch=b64 -S connect,bind,execve -F key=runtime_watchdog`
* **Events Parsed & Hash-Chained:** `228` live kernel events ingested and verified (`ChainEntries=228`, `Tip=17c0736fee5450ab...`) in `< 45 ms` using Python 3.12 standard library only (`0` external dependencies).
* **High-Signal Detection:** Caught `[RW-003] CRITICAL` privilege escalation (`uid=1000 -> euid=0`) and `/tmp` execution (`RW-001`) while compressing raw kernel records by `> 96%` for downstream local `Ollama` SLM triage.

## 2. Empirical Research Discovery: Ubuntu Rust `uutils-coreutils` Path Calibration
* **Observation:** On modern Ubuntu (`25.10+`) testbeds (`seclab01`), standard system utilities (`ls`, `cat`, `chmod`, `sudo`) resolve in kernel `auditd` `exe=` records to `/usr/lib/cargo/bin/coreutils/*` and `/usr/lib/cargo/bin/sudo` rather than `/usr/bin/` or `/bin/`.
* **Impact:** Naive POSIX path allowlists generated an `87.5%` false-positive rate (`7/8` alerts) on routine OS operations. Adding `/usr/lib/cargo/bin/` to `trusted_bin_prefixes` in `configs/watchdog_policy.json` (and re-signing `.sha256`) reduced false positives to `0%` with zero sensor code modifications.

## 3. Automated Security Regression Suite (`tests/test_watchdog.py`)
* **Result:** `6/6` automated security unit tests passing in `0.004s` (`PolicyIntegrityError`, `PathContainmentError`, `NFKC + LLM01` redaction, `ChainTamperError`, Rust coreutils calibration, and `CWE-117` formula escaping).
