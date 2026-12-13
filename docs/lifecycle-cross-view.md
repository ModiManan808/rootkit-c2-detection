# Lifecycle cross-view experiment

The eBPF sensor observes lifecycle events independently of the userspace-visible `ps`, `lsmod`, procfs and sysfs inventories. Both views depend on kernel integrity. A sufficiently privileged kernel compromise can affect either. The archived logs keep their original labels for reproducibility.

## Managed benign process trial on Ubuntu

Run these commands from the project root on the isolated Ubuntu VM with its initial PID namespace and corresponding procfs mount. This workflow starts the existing monitor and one short-lived Python process. Live attachment and signal delivery are pending verification on the VM.

```sh
sudo apt install python3-bpfcc "linux-headers-$(uname -r)"
uname -r
dpkg-query -W python3-bpfcc
sudo /usr/bin/python3 -m ebpf.run_lifecycle runs/lifecycle-preflight --preflight-only
cat runs/lifecycle-preflight/preflight.json
sudo /usr/bin/python3 -m ebpf.run_lifecycle runs/lifecycle-benign --duration 10 --ready-timeout 30
cat runs/lifecycle-benign/status.json
tail -n 1 runs/lifecycle-benign/trial.jsonl
```

Use a fresh output directory for each invocation. Expect `preflight-passed` from the first invocation. This means the installed userspace prerequisites, matching kernel headers, and required tracefs entries were accessible. BCC must still compile and attach successfully for the monitor to write `trial_ready`.

For the second invocation, expect exit code 0 and `telemetry-valid` only if the monitor stayed up for the requested observation window, recorded the child's fork, exec and exit with the same PID and start generation, and finished with both loss counters at zero. The raw evidence is `trial.jsonl`, with diagnostics in `monitor.stdout.log` and `monitor.stderr.log`. A failed prerequisite produces `not-run`. An early exit, timeout, invalid journal, or incomplete activity produces `inconclusive` with a nonzero exit code. Read the saved status and logs for the cause. A valid benign run establishes that the workload was observed in that session.

Check interruption with a fresh path. Wait until `trial_ready` appears in the journal from another terminal, then press Ctrl+C before the observation ends.

```sh
sudo /usr/bin/python3 -m ebpf.run_lifecycle runs/lifecycle-interrupt --duration 30 --ready-timeout 30
echo $?
cat runs/lifecycle-interrupt/status.json
ps -eo pid,args | grep '[l]ifecycle_monitor.py.*lifecycle-interrupt'
```

Expect exit code 130, `inconclusive` in the saved status, and no matching monitor process.

## Ubuntu prerequisites and journal

Live attachment, benign calibration and specimen trials are pending on the author's isolated Ubuntu VM. Use the VM's system Python with its BCC bindings and matching kernel headers. Record the exact kernel release and BCC package version alongside the journal.

```sh
sudo apt install python3-bpfcc "linux-headers-$(uname -r)"
mkdir -p runs
uname -r
dpkg-query -W python3-bpfcc
sudo /usr/bin/python3 ebpf/lifecycle_monitor.py runs/benign-lifecycle.jsonl --duration 120 --sample-ms 250 --measure-module "$BENIGN_MODULE"
```

Set `BENIGN_MODULE` to the name of the approved benign module before running the capture. Use a new journal per trial. `trial_ready` marks completed attachment. Capture covers module generations and process forks observed while attached. Existing objects at startup are outside the ledger. Run in the initial PID namespace with the corresponding host procfs mount.

## Module reconciliation and calibration

- `module_load` records the module name and monotonic time. `module_free` ends the current generation with the same name. A load is a lifecycle record.
- Every 250 ms by default, the monitor samples `/proc/modules` and `/sys/module`. It records `module_first_visible` once the generation appears in both. The elapsed time is sampled, so its resolution depends on cadence and scheduling.
- The monitor uses the fitted grace at its recorded cadence, with a warning and a 2,000 ms fallback until module calibration exists. A candidate also requires two successive samples in which an expected-live module is absent from at least one inventory.
- With `--measure-module`, the monitor logs stable visibility and absence for the selected benign module. Collect complete benign cycles and fit the grace before evaluating the specimen. [Module calibration method](calibration-methodology.md#module-visibility-grace)

## Process reconciliation and trial decisions

- Scheduler fork, exec and exit records use the host process-group PID and the leader's start generation. The kernel-side BPF task map is maintained by the scheduler hooks before perf delivery. It supplies the task view independently of procfs and shares the same hooks as the event stream.
- The candidate condition requires a seen fork, no matching group exit, the same generation in the kernel map, and an absent PID in two successive procfs samples. Exec preserves generation. The monitor targets whole process groups, so ordinary thread exit does not retire a surviving group.
- In a separate benign trial, spawn and reap short-lived commands while the monitor is ready. Expect fork and exit records for the observed generations and no unexplained candidates. For the author's separate specimen trial, compare candidates to independently documented hiding observations from that same trial.
- A complete trial ends with `telemetry-valid`. Any reported perf loss, BPF submission or map failure, interruption, or capture error makes it `telemetry-invalid/inconclusive`. A journal without its completion record is also inconclusive. Earlier candidates in an invalid journal are provisional. A valid trial still needs evidence that the intended activity occurred.

Candidate `elapsed_ns` is time from load or fork to the alert sample on the same monotonic clock. This is an observation-to-candidate interval. In the process case, fork can precede the onset of hiding.
