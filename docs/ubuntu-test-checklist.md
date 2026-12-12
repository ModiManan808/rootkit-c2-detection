# Fresh Ubuntu VM test checklist

The author will perform this validation on an isolated Ubuntu VM. Install the prerequisites in the [Ubuntu setup guide](ubuntu-setup.md), activate `.venv`, and run the commands below from the repository root. Use fresh directories under `runs/` to keep each attempt's output.

## 1. Module 1 — Kernel evidence and baseline

Review the evidence from your separate Module 1 lab run. Use the [archived demo transcript](evidence/full_demo_transcript.log) and its [matching eBPF log](../ebpf/ground_truth_logs/ground_truth_run.log) as the comparison.

- [ ] **Module loads.** Pass when the transcript records both successful module loads and eBPF records a module-load event for each corresponding loader PID from this run. Fail if either load failed or the independently observed load is missing.
- [ ] **Process hiding.** Pass when the same target PID was visible before the test, became absent from process enumeration, and still had a readable process status. The eBPF log should record its fork and establish it was alive at the observation. Fail if the process exited, the identity differs, or the listing and direct observation show no discrepancy.
- [ ] **Module self-hiding.** Pass when the transcript confirms the module loaded and was then absent from the module inventory, with a separate observation that it remained loaded. Fail if the inventory change can be explained by a failed load or an unload.
- [ ] **Baseline comparison.** Compare auditd, chkrootkit, and rkhunter findings against the exact PIDs and observations from the same run. The archive yielded `PARTIAL` for process hiding because chkrootkit warned without identifying the target, and `MISSED` for module self-hiding. Confirm whether the new evidence supports those results. Record changes separately. A generic scanner alert or a module-load record alone does not confirm detection of hiding.

Keep the new transcript and eBPF log together. PIDs and times should agree within the new run and will differ from the archived example.

Use the [lifecycle experiment](lifecycle-cross-view.md) to calibrate and verify the new cross-view sensor, and the [Tracee protocol](tracee-comparison.md) for two separate comparison windows.

## 2. Module 2 — Beacon capture and benign control

- [ ] Capture the beacon and analyze both evidence formats.

  ```sh
  sudo "$PWD/.venv/bin/python" module2-c2-beacon/capture_run.py runs/ubuntu-beacon --duration 180
  tcpdump -nn -r runs/ubuntu-beacon/traffic.pcap -c 5
  python -m detection.beacon_detector runs/ubuntu-beacon/checkins.csv
  python -m detection.beacon_detector runs/ubuntu-beacon/traffic.pcap
  ```

  **Pass:** The capture exits successfully and prints `Acknowledged check-ins: ...`. The packet preview shows IPv4 loopback traffic on TCP port 8765. Both detector runs report `[DETECTED] 127.0.0.1`, matching request counts, at least 10 intervals, and relative standard deviation at or below the displayed cutoff.

  **Fail:** The listener or capture reports an error, the PCAP is empty, counts differ, or either detector returns `MISSED`. Keep `runs/ubuntu-beacon/listener.log` with the CSV and PCAP for diagnosis.

- [ ] Capture the irregular benign control and check its verdict.

  ```sh
  sudo "$PWD/.venv/bin/python" module2-c2-beacon/capture_run.py runs/ubuntu-benign --benign
  python -m detection.beacon_detector runs/ubuntu-benign/checkins.csv
  python -m detection.beacon_detector runs/ubuntu-benign/traffic.pcap
  ```

  **Pass:** The capture reports 13 acknowledged requests. Both detectors report `[MISSED]` with 13 requests, 12 intervals, and relative standard deviation above the displayed cutoff.

  **Fail:** Either detector flags the benign control or has too few samples to assess it. An insufficient-samples `MISSED` does not pass this step.

## 3. Module 3 — Pipeline and Word reports

- [ ] Run the live pipeline using a fresh output path. It correlates archived Module 1 evidence, captures both Module 2 samples, and generates the reports.

  ```sh
  sudo "$PWD/.venv/bin/python" run_pipeline.py runs/ubuntu --duration 180
  ls -1 runs/ubuntu/reports/*.docx
  ```

  **Pass:** The pipeline exits successfully, prints a `Summary:` path, and produces four readable files.

  | File | Expected report content |
  | --- | --- |
  | `rootkit_process_hiding.docx` | `PARTIAL` with the archived target PID and unattributed chkrootkit warning |
  | `rootkit_module_hiding.docx` | `MISSED` with the same-run eBPF load and inventory discrepancy |
  | `http_beaconing.docx` | `DETECTED` with the live CSV and PCAP paths and computed timing stats |
  | `summary.docx` | All three verdicts, evidence paths, and the ATT&CK references |

  **Fail:** The command exits with an error, a file is missing or unreadable, the HTTP verdict differs from the new detector log, or the rootkit reports differ from the archived evidence. Check `beacon_detector.log` and `benign_detector.log` inside the run directory.
