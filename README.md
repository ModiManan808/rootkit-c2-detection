# Detection Validation Against Kernel Rootkit and C2 Beaconing Techniques

**Domain:** Malware Analysis / Purple Teaming & Detection Engineering

## Problem Statement

Organizations invest heavily in detection tools (EDR, SIEM, host-based monitoring) and generally assume these tools will catch real attacker behavior once deployed — an assumption that's rarely tested. This project asks a narrower, testable question:

> *Does our specific detection setup catch this specific, real attacker technique, and if not, why not?*

## Objectives

- Implement a real Linux kernel-level rootkit that hides a process and a kernel module via syscall hooking.
- Implement a C2 beaconing simulator that mimics real covert, periodic outbound communication.
- Observe kernel lifecycle events through an eBPF cross-view sensor and record HTTP check-ins with a loopback packet capture.
- Evaluate existing security controls against the lab observations. Module 1 uses auditd, chkrootkit, and rkhunter. Module 2 uses Suricata and Zeek, with the lab timing rule retained as a research comparator.
- Compare the lab observations against what the detection layer flags.
- Auto-generate a structured gap-analysis report per technique.

## Background

This project sits within an established practice known as purple teaming / detection engineering — validating detection controls against real, reproducible attacker techniques rather than trusting vendor claims. Two reference tools informed its design:

- **Atomic Red Team** (Red Canary) — an open-source library of single-technique attack simulations mapped to MITRE ATT&CK.
- **MITRE CALDERA** — an automated adversary emulation platform for observing detection coverage in real time.

Both are largely userland- and Windows-oriented. This project's contribution is a Linux kernel-level rootkit technique combined with a purpose-built eBPF detection/instrumentation layer, plus a network-layer C2 beaconing technique, covering two distinct stages of the attack lifecycle (defense evasion and command-and-control, per MITRE ATT&CK).

## Scope

| Module | Contents |
|---|---|
| **Module 1: Kernel Rootkit** | LKM with syscall hooking, process and module hiding, eBPF cross-view evidence, and baseline detection |
| **Module 2: C2 Beaconing** | Periodic loopback check-ins, packet capture, and CSV or PCAP periodicity detection |
| **Module 3: Gap Analysis & Reporting** | Lab evidence and detector comparison, three Word reports and a combined summary |

**Explicitly out of scope:** no interaction with real/third-party/production systems, no live malware samples, no persistence beyond the lab VM, no external exfiltration. Everything runs in an isolated VM.

## Technology Stack

| Component | Technology |
|---|---|
| Rootkit development | C, Linux Kernel Modules (LKM) |
| Kernel/network instrumentation | eBPF (bcc / libbpf) |
| Beaconing simulator | Python |
| Baseline detection | auditd, chkrootkit, rkhunter, custom eBPF alerting, Scapy |
| Reporting engine | Python, python-docx |
| Lab environment | Isolated Linux VM |

## Repository Structure

```
rootkit-c2-detection/
├── detection/                   # Shared three-tier detection architecture
│   ├── detection_result.py      # DetectionResult / GapAnalysisEntry schema
│   ├── adapters/                # Per-tool adapters (auditd, chkrootkit, rkhunter, ...)
│   ├── correlation/              # Compare lab observations with detector output
│   └── manual/                   # Human-reviewed findings
├── ebpf/
│   └── ground_truth_logs/        # eBPF probe output (module load, fork/exit events)
├── module1-rootkit/               # LKM: syscall hooking, process/module hiding
├── module2-c2-beacon/             # Loopback check-ins, HTTP listener, and packet capture
├── module3-reporting/             # Word report generator
├── run_pipeline.py                # Module 1 evidence replay and Module 2 capture or replay
├── docs/
│   ├── evidence/                  # Saved logs and real loopback captures
│   └── reports/                   # Generated gap reports
├── .gitignore
└── README.md
```

---

## Project Status

Implementation is complete for all three modules. The beacon, listener, capture, detector, and report pipeline passed functional checks on Windows loopback. A full run on a fresh Ubuntu VM remains pending and will be performed by the author. That run includes Module 1, which requires Linux and has archived evidence from an earlier lab run.

### ✅ Module 1 — Kernel Rootkit

- Archived observations show the process absent from enumeration while direct `/proc` access confirmed it was alive. Module self-hiding was observed as an absent inventory entry after a confirmed load. [Demo transcript](docs/evidence/full_demo_transcript.log)
- The transcript’s module-load and process-fork events are backed by the same-run eBPF log. The baseline tools were auditd, chkrootkit, and rkhunter. [Matching eBPF log](ebpf/ground_truth_logs/ground_truth_run.log)
- eBPF provides an independent observation path relative to the userspace-visible inventory. Its probes, maps and transport still depend on kernel integrity.
- The lifecycle ledger reconciles observed generations against procfs and sysfs. Portable checks passed. Live validation remains blocked by the tested Ubuntu VM's BCC compilation failure. Ubuntu 24.04 LTS with the 6.8 GA kernel is a proposed, untested alternative. [Lifecycle experiment](docs/lifecycle-cross-view.md)

### Shared Detection Architecture

- **Adapter tier** — normalizes raw tool output (auditd, chkrootkit, rkhunter) into a common `DetectionResult` shape.
- **Correlation tier** — compares detection output against eBPF and listener evidence to produce a per-technique `DetectionStatus` (detected / missed / partial).
- **Manual tier** — human-reviewed findings merged in alongside automated results.

### ✅ Module 2 — HTTP beaconing detection validation

The mentor dashboard has three research pages. **Kernel** compares conventional and independent observations. **Network** follows benign traffic on localhost or the host-only network and replays the archived beacon recording. **Reports** compares the selected run with historical findings and provides the Word downloads. [Ubuntu–Kali acceptance and presentation guide](docs/final-lab-acceptance.md)

The localhost experiment manager adds run controls, the persistent Kali listener, tool readiness, and per-run reports. [Experiment dashboard and mentor workflow](docs/experiment-dashboard.md)

- Module 2 evaluates existing controls against known lab HTTP behavior. Suricata EVE and Zeek logs supply external visibility and security evidence. The existing timing detector is an additional research comparator. The mentor demo supports archived replay and live benign localhost capture, with optional Word reports. [Ubuntu demo commands and manual walkthrough](docs/module2-mentor-demo.md) · [Offline validation](docs/module2-control-validation.md)
- Fresh Windows benign runs reconciled both listener and PCAP counts. In the author's Ubuntu diagnostic, both engines achieved 13/13 HTTP visibility on a checksum-corrected copy of the irregular recording. The demo preserves original PCAPs and verifies checksum-only replay copies. Fresh Ubuntu verification of both workloads and profile applicability remains pending.
- The agent sends a fixed JSON check-in to `127.0.0.1:8765` with 5–15 seconds of jitter between requests. The listener records the UTC timestamp and peer address in a CSV.
- The detector reports `DETECTED` for a source with at least 10 inter-arrival intervals and relative standard deviation at or below the configured cutoff. It warns and falls back to 40% without a fit. Regular benign traffic can still trigger it. [Calibration methodology](docs/calibration-methodology.md)
- A 15½-minute Windows loopback run recorded 98 check-ins. The detector reported `DETECTED` with a 9.59-second mean gap and 30.86% relative standard deviation. [Raw check-ins](docs/evidence/beacon_checkins.csv) · [Detector output](docs/evidence/beacon_detector_run.log)
- A second Windows loopback run recorded 19 beacon check-ins. The detector returned `DETECTED` from both CSV and PCAP, with 23.20% relative standard deviation from the packet timestamps. It returned `MISSED` for 13 irregular benign requests on the same endpoint, with 103.28% relative standard deviation from the packet timestamps. [Beacon capture](docs/evidence/beacon_pcap_run.pcap) · [Beacon verdicts](docs/evidence/beacon_pcap_detector.log) · [Benign capture](docs/evidence/benign_http_run.pcap) · [Benign verdicts](docs/evidence/benign_http_detector.log)

### ✅ Module 3 — Gap Analysis & Reporting

- Process hiding was `PARTIAL`. Chkrootkit reported a hidden-process warning without identifying the observed PID. [Process hiding report](docs/reports/rootkit_process_hiding.docx)
- Module self-hiding was `MISSED` in the archived run. The eBPF load event matched the transcript and the live inventory check showed the module absent. [Module self-hiding report](docs/reports/rootkit_module_hiding.docx)
- HTTP beaconing was `DETECTED` from the packet timing. [HTTP beaconing report](docs/reports/http_beaconing.docx) · [Combined summary](docs/reports/summary.docx)
- Import offline Suricata and Zeek trial manifests with `analyze --suricata-trial` and `--zeek-trial`. Report generation adds a Module 2 table for visibility, attributed alerts, coverage gaps, and benign outcomes alongside the historical verdict. RITA is deferred pending eligible evidence. [Import and interpretation](docs/module2-control-validation.md#2-record-scope-and-import-the-tool-output)
- A closed lifecycle journal can be imported into a separate Word section with telemetry validity, calibration provenance, and any independently corroborated observations. [Import a lifecycle journal](docs/lifecycle-cross-view.md#import-a-closed-journal-into-the-word-reports)
- Per-run Word reports include the archived kernel walkthrough, HTTP topology and reconciliation figures when recorded, and separate sections for control comparisons and evidence provenance. In **Reports**, choose a finished experiment with a finalized evidence manifest. [Dashboard guide](docs/experiment-dashboard.md) · [Final Ubuntu–Kali acceptance guide](docs/final-lab-acceptance.md)
- These results apply to the recorded lab conditions. The author observed the fixed benign workload with Tracee 0.24.1 on Ubuntu. Signature readiness and separate out-of-box and tuned specimen comparisons remain unverified. [Tracee protocol](docs/tracee-comparison.md)
- Both hiding behaviors map to Rootkit under Stealth in current Enterprise ATT&CK, which split the former Defense Evasion tactic. HTTP beaconing maps to Web Protocols under Command and Control. [T1014](https://attack.mitre.org/techniques/T1014/) · [ATT&CK v19 changes](https://attack.mitre.org/resources/updates/updates-april-2026/) · [T1071.001](https://attack.mitre.org/techniques/T1071/001/)

## How to run on Ubuntu

Follow the [Ubuntu validation guide](docs/ubuntu-validation.md) for prerequisites, live readiness checks, and expected results. From the repository root, use a fresh directory for each command.

```sh
.venv/bin/python run_pipeline.py replay runs/replay --demo --no-pause
sudo "$PWD/.venv/bin/python" run_pipeline.py preflight runs/preflight
sudo "$PWD/.venv/bin/python" run_pipeline.py observe runs/defensive-observation
sudo "$PWD/.venv/bin/python" run_pipeline.py network runs/benign-network
.venv/bin/python run_pipeline.py report runs/network-report --from-run runs/benign-network
```

The unified CLI also provides `analyze` for external evidence and `calibrate` for labeled datasets. Live Tracee uses `observe --skip-bcc --tracee out-of-box` or `--tracee tuned` in separate runs. Each unified run records evidence and checksums in its manifest under the selected `runs/` directory. Curated archives stay in `docs/evidence/`, `docs/reports/`, and `ebpf/ground_truth_logs/`. Use `--demo` for interactive narration. The existing `run_pipeline.py OUTPUT --replay` command remains available.

---

## Evaluation Plan

- **Correctness**: each technique reliably reproduces its intended real-world behavior (e.g., process is genuinely hidden from `ps` but present in the true kernel task list).
- **Detection coverage**: number of techniques (out of 2, across component behaviors) flagged by baseline detection vs. missed.
- **Report quality**: each generated report reviewed for completeness — evidence, impact, remediation — against professional VAPT reporting standards.

## Expected Outcome

The lab workflow combines archived kernel observations with fresh or archived HTTP timing evidence. The resulting reports show which baseline tools flagged the observed behavior and where coverage was partial or missing.
