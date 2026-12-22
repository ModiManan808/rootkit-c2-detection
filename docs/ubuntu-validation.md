# Ubuntu validation guide

Run from the repository root on an isolated Ubuntu VM. Each command takes a fresh output directory under `runs/`. The defensive commands run only fixed benign workloads. Keep any specimen experiments separate and import their saved evidence later.

**Ubuntu baseline acceptance is mixed.** On commit `47923b9`, the author verified authorized preflight and all required tracepoints on `7.0.0-48-generic`. BCC failed while compiling the lifecycle collector and produced no telemetry. The independent Tracee v0.24.1 benign trial observed its fixed workload with zero reported losses and clean shutdown. Signature readiness and the new dashboard feed still require Ubuntu validation. Ubuntu 24.04 LTS on its supported, updated 6.8 GA kernel is a proposed comparison environment. Leave system headers and compiler assertions intact. [Module 1 acceptance record and dashboard checks](module1-live-validation.md) · [Canonical kernel lifecycle](https://ubuntu.com/kernel/lifecycle)

## Install and establish the archive baseline

Use Python 3.10 or newer. The virtual environment gets the pinned Scapy and python-docx packages from `requirements.txt`. The lifecycle monitor uses Ubuntu's BCC bindings through `/usr/bin/python3` and needs headers for the running kernel. Scapy performs the packet capture. On Ubuntu 24.04, the `tcpdump` package pulls in the libpcap runtime. Tracee is only required for its separate observation sessions. Saved auditd, chkrootkit, and rkhunter logs can be analyzed without installing those tools. [Ubuntu tcpdump package dependencies](https://packages.ubuntu.com/en/noble/tcpdump)

```sh
uname -r
sudo apt update
sudo apt install python3-venv python3-bpfcc tcpdump "linux-headers-$(uname -r)"
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python run_pipeline.py replay runs/vm-replay --demo --no-pause
```

Expect four Word files under `runs/vm-replay/reports/`. The archived primary verdicts are **PARTIAL** for process hiding, **MISSED** for module hiding, and **DETECTED** for HTTP timing. Use `--demo` without `--no-pause` for interactive presentation. A legacy replay remains available as `.venv/bin/python run_pipeline.py runs/vm-legacy --replay`.

## Validate live benign observation

```sh
sudo "$PWD/.venv/bin/python" run_pipeline.py preflight runs/vm-preflight
sudo "$PWD/.venv/bin/python" run_pipeline.py observe runs/vm-lifecycle --duration 10 --ready-timeout 30
.venv/bin/python run_pipeline.py report runs/vm-lifecycle-report --from-run runs/vm-lifecycle
sudo "$PWD/.venv/bin/python" run_pipeline.py network runs/vm-network
.venv/bin/python run_pipeline.py report runs/vm-network-report --from-run runs/vm-network
```

- For lifecycle, check `lifecycle/status.json` and `lifecycle/trial.jsonl`. Require `trial_ready`, matched fork/exec/exit for the same generation, and a loss-free terminal record. A BCC compilation failure yields `INCONCLUSIVE` with details in `lifecycle/monitor.stderr.log`. For cleanup verification, repeat `observe` with a fresh path and `--duration 30`, press Ctrl+C after readiness, and confirm exit 130, an interrupted manifest, and no surviving monitor for that directory.
- For the localhost network control, check the listener CSV and PCAP counts in `analysis.json`. At the default cutoff the expected result is `MISSED`, labelled an expected negative. A detection on this known benign run is a false positive and remains in the evidence. Empty analyzed evidence or a CSV/PCAP count mismatch is `INCONCLUSIVE`. A missing input file or a capture command that exits with an error makes the run `FAILED`.
- Each new run keeps its artifacts in the requested directory under `runs/`. Depending on the mode it may contain `lifecycle/`, `tracee/`, `network/`, `baseline-tools/`, `calibration/`, or `reports/`. Keep those outputs separate from the curated archives in `docs/evidence/`, `docs/reports/`, and `ebpf/ground_truth_logs/`.
- The manifest records stage states, input provenance, and SHA-256 checksums. Unrequested collectors are omitted from the stage list. A requested collector whose prerequisites fail has stage status `NOT RUN` and causes a nonzero exit. The run can be `INCONCLUSIVE` even when a stage was `NOT RUN`. Exit 1 signals failure or an inconclusive requested run, and operator interruption exits 130. Report generation can read a finalized unsuccessful run. Check its source manifest for collection status alongside the report verdicts.

## Validate Tracee separately

Obtain the pinned **Tracee 0.24.1** executable for your VM architecture and verify it against its release checksum. Set `TRACEE` to the absolute path of the verified executable. These sessions can run independently of the BCC check. [Release assets](https://github.com/aquasecurity/tracee/releases/expanded_assets/v0.24.1) · [Tracee prerequisites](https://aquasecurity.github.io/tracee/v0.24/docs/install/prerequisites/)

```sh
TRACEE=/absolute/path/to/verified/tracee
"$TRACEE" version
sudo "$PWD/.venv/bin/python" run_pipeline.py observe runs/vm-tracee-default \
  --skip-bcc --tracee out-of-box --tracee-bin "$TRACEE"
sudo "$PWD/.venv/bin/python" run_pipeline.py observe runs/vm-tracee-tuned \
  --skip-bcc --tracee tuned --tracee-bin "$TRACEE"
```

In each run, review `tracee/<mode>/trial.json`, the JSONL events, diagnostic log, and both loopback metrics snapshots. A complete benign capture matches the fixed child exec, has clean shutdown, and has explicit no-loss counters for the measured window. Its specimen verdict is `NOT APPLICABLE`. Missing prerequisites yield `NOT RUN`. Unobserved workload, unknown or nonzero losses, and uncertain shutdown yield `INCONCLUSIVE`. The benign run establishes coverage of its child event only. [Tracee metrics](https://aquasecurity.github.io/tracee/v0.24/docs/flags/server.1/) · [Pinned counter definitions](https://github.com/aquasecurity/tracee/blob/v0.24.1/pkg/metrics/stats.go)

## Import evidence and record calibration

For Module 2 security-control comparisons, use the [offline Suricata and Zeek procedure](module2-control-validation.md) before importing the saved tool logs.

The following is an offline example using the curated benign network archive and a saved tool log. Choose `--origin synthetic` for fixtures. Optional flags accept a closed `--lifecycle-journal`, `--lifecycle-origin`, `--lifecycle-corroboration`, `--tracee-out-of-box`, `--tracee-tuned`, `--chkrootkit-log`, and `--rkhunter-log`. Tracee comparison inputs must be externally collected specimen manifests and their sibling JSONL files. [Lifecycle import](lifecycle-cross-view.md#import-a-closed-journal-into-the-word-reports) · [Tracee import format](tracee-comparison.md#import-evidence-into-word-reports)

```sh
.venv/bin/python run_pipeline.py analyze runs/vm-import --origin archived --label benign \
  --csv docs/evidence/benign_http_checkins.csv --pcap docs/evidence/benign_http_run.pcap \
  --auditd-log docs/evidence/auditd_module_load.log
.venv/bin/python run_pipeline.py report runs/vm-import-report --from-run runs/vm-import
.venv/bin/python run_pipeline.py calibrate runs/vm-fit --provisional --provenance "archived pipeline check" \
  --benign docs/evidence/benign_http_checkins.csv --beacon docs/evidence/beacon_pcap_checkins.csv
.venv/bin/python run_pipeline.py network runs/vm-fit-check --origin archived --label benign \
  --csv docs/evidence/benign_http_checkins.csv --calibration runs/vm-fit/calibration/fitted.json
```

The last command checks that the file can be applied. Its input was also used for fitting, so it supplies no independent evaluation. For genuine calibration, pass distinct labeled runs in one format per run. Supply valid benign lifecycle timing journals with `calibrate OUTPUT --module-journal J1 J2 --provenance "VM and activity"`. The existing fitters retain their sampling and holdout rules. Fitted files stay in their run directories until selected explicitly. [Calibration methodology](calibration-methodology.md)
