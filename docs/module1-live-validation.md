# Module 1 live observation gate

This procedure tests the existing defensive collector with its fixed ordinary-process workload on the isolated Ubuntu VM. Keep the dashboard unprivileged. The archived specimen evidence remains a separate source.

## Record the environment

From the repository root, record the running kernel, installed and candidate packages, and whether tracefs is mounted. Use the dashboard virtual environment from the [Ubuntu setup](ubuntu-validation.md#install-and-establish-the-archive-baseline).

```sh
uname -r
cat /etc/os-release
apt-cache policy python3-bpfcc libbpfcc bpfcc-tools
findmnt -t tracefs
/usr/bin/python3 -I -c 'from bcc import BPF; print("BCC import passed")'
```

The earlier authorized BCC compile failure and the later ordinary-account tracepoint failure are separate observations. If authorized collection on the current kernel reproduces the compilation failure, preserve the compiler output. A separate Ubuntu 24.04 LTS VM with the supported, updated 6.8 GA kernel remains an unverified comparison environment. [Canonical kernel lifecycle](https://ubuntu.com/kernel/lifecycle)

## Test the same route used by the dashboard

Follow the [restricted collector installation](experiment-dashboard.md#optional-ubuntu-kernel-collector) to install the reviewed files and exact sudoers entries. Reinstall the administrator-owned copy when it differs from the checkout. Run the following from a regular account. Use fresh output directories on repeats.

```sh
HELPER=/opt/detection-lab/demo/kernel_bridge.py
.venv/bin/python -m demo.kernel_bridge receive preflight none \
  --helper "$HELPER" --output runs/m1-authorized-preflight
cat runs/m1-authorized-preflight/lifecycle/preflight.json

.venv/bin/python -m demo.kernel_bridge receive observe none \
  --helper "$HELPER" --output runs/m1-authorized-observe
cat runs/m1-authorized-observe/lifecycle/status.json
grep -E 'trial_ready|trial_end' runs/m1-authorized-observe/lifecycle/trial.jsonl
```

If preflight cannot produce a bundle, check the helper path ownership and exact noninteractive sudo rule first. If it produces a bundle, inspect its `errors`, `collector_permissions`, and `tracepoint_status`. Under the ordinary account, unreadable tracepoint IDs are unverified. Under the helper, inspect headers, tracefs, and the five tracepoint IDs listed in the JSON before attempting collection.

Require `status: telemetry-valid`, a real `trial_ready`, a single process generation with matching fork, exec and exit for the recorded workload PID, and a terminal record with zero `perf_lost` and `bpf_failures`. When the journal reports `failure_stage: bcc-initialize`, read `lifecycle/monitor.stderr.log` to identify the compiler or initialization error. `failure_stage: attach` requires inspecting the actual attachment error. Retain `kernel-runner.log` and `manifest.json`. Failed or unavailable evidence stays failed, not run, or inconclusive according to its recorded status.

## Check Tracee and dashboard control separately

Use the pinned Tracee executable under the restricted helper’s system PATH. `tracee version` should identify v0.24.1. For an isolated Tracee-only test independent of BCC, use the [Tracee-only commands](ubuntu-validation.md#validate-tracee-separately). Check tuned event listing, BTF, readable kernel symbols, matched benign exec, actual loss counters and clean shutdown. [Tracee prerequisites](https://aquasecurity.github.io/tracee/v0.24/docs/install/prerequisites/)

```sh
.venv/bin/python demo/dashboard.py runs/m1-live-dashboard --manage --kernel-helper "$HELPER"
```

Open `http://127.0.0.1:8000`, then use **Lab Tools → Benign kernel sensor check**. Start one run and compare its evidence with the standalone helper trial. Start a second run, use **Stop** while it is active, and check that the job ends as interrupted and no collector remains for that run. Ready and complete telemetry confirms observation of the ordinary workload only. Auditd, Chkrootkit and Rkhunter are outside this live collector path. Their archived and imported observations remain available separately.
