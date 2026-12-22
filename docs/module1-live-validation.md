# Module 1 live observation gate

This procedure tests the existing defensive collector with its fixed ordinary-process workload on the isolated Ubuntu VM. Keep the dashboard unprivileged. The archived specimen evidence remains a separate source.

## Ubuntu acceptance reported for `47923b9`

The author ran Ubuntu 26.04.1 LTS, kernel `7.0.0-48-generic`, BCC `0.35.0` and Tracee `v0.24.1`. Authorized lifecycle preflight passed and all required tracepoints were available. The custom collector failed at `bcc-initialize` at `linux/fs.h:2436`, in the static assertion involving `sizeof(struct filename) % 64 == 0`. No custom lifecycle telemetry was collected. BCC compatibility remains unresolved.

The separate Tracee benign trial passed. BTF and kallsyms were accessible. It matched `sched_process_exec` for PID `107057` and `/usr/bin/true`, reported zero lost events, and shut down cleanly. The run took about 27.8 seconds and the event file was 88,859 bytes. These are results for that trial only. The warning `lstat /usr/local/bin/signatures: no such file or directory` leaves signature readiness unverified.

On the subsequent `fed53c4` dashboard, the author verified the restricted helper route and retrieval of actual current-run evidence. The conventional process and Tracee event matched on PID. The BCC compatibility failure and unverified Tracee signature readiness remain separate from that result.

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

The official x86-64 v0.24.1 release archive was checked against its published SHA-256. It contains `./dist/tracee` and `./dist/signatures/builtin.so`. The observed lookup under `/usr/local/bin` is consistent with moving the executable without its sibling directory. Check the installed layout against the verified release, keep the matched binary and plugin together in an administrator-owned location, and confirm actual signature loading and selected policy separately before claiming security coverage. An empty directory can silence a missing-path warning without supplying signatures. [Pinned release assets](https://github.com/aquasecurity/tracee/releases/expanded_assets/v0.24.1) · [Tracee signature configuration](https://aquasecurity.github.io/tracee/dev/docs/flags/signatures-dir.1/)

```sh
.venv/bin/python demo/dashboard.py runs/m1-live-dashboard --manage --kernel-helper "$HELPER"
```

Open `http://127.0.0.1:8000`, then use **Kernel → Live benign observation → Start observation**. Compare the two views and the Tracee tool card with the standalone helper trial. Start a second run, use **Stop** while it is active, and check that the job ends as interrupted and no collector remains for that run. Ready and complete telemetry confirms observation of the ordinary workload only. Auditd, Chkrootkit and Rkhunter are outside this live collector path. The last release's Ubuntu acceptance is author-reported. The workspace rebuild needs its own Ubuntu browser acceptance.

For the live feed, ensure **Lab Tools → Settings → Tracee mode** is **out-of-box** before creating the run. Use the updated administrator-owned helper. Check that elapsed time and collector phases update during the run, the process runner records its own PID and exit, and the independent record shows the matching PID and raw Tracee timestamp when present. Compare against `tracee/out-of-box/events.jsonl` and `trial.json` after the bundle arrives. The browser preview is bounded and may omit a record that remains in the full evidence file. A missing preview is unavailable, never a detection verdict. Confirm the BCC and Tracee outcomes display separately.

## View a finalized lifecycle import

Pass an existing finalized `analyze` run produced by the [lifecycle import workflow](lifecycle-cross-view.md#import-a-closed-journal-into-the-word-reports). The dashboard verifies its manifest and runs the existing lifecycle and corroboration checks before displaying the two views.

```sh
.venv/bin/python demo/dashboard.py runs/m1-import-view --manage --kernel-evidence runs/vm-import
```

Open **Kernel → Imported lifecycle evidence**. Match candidate identity, timestamps, corroboration and provenance to the source run. An invalid journal or unresolved candidate remains inconclusive. The preview shows up to 30 records per technique. Imported scanner reports remain available through the existing reporting workflow.

## Phase A.2 full defensive baseline acceptance

The author verified Phase A on Ubuntu with matching Tracee and process-runner PID `122942`, measured Tracee duration `19.5 s`, and current evidence and diagnostics. The three baseline tools did not run in that trial. Custom BCC still failed to compile, and Tracee signature readiness was unverified.

Install the distribution packages if they are missing. Check the audit daemon and the existing `module_load` rule.

```sh
sudo apt install auditd chkrootkit rkhunter
systemctl is-active auditd
sudo auditctl -l
```

The dashboard queries the recorded `module_load` key through `ausearch`. It does not install rules, start services or exercise specimens. Review the installed scanner configurations on the isolated VM before authorizing the full scans. Rkhunter runs its complete check with normal output, a run-local logfile and mail-on-warning disabled. It does not update its database or properties. [Audit query behavior](https://manpages.ubuntu.com/manpages/noble/man8/ausearch.8.html) · [Rkhunter options](https://manpages.ubuntu.com/manpages/noble/man8/rkhunter.8.html)

Refresh the administrator-owned helper using the [restricted installation procedure](experiment-dashboard.md#optional-ubuntu-kernel-collector). Grant a separate exact sudoers entry with `visudo`. Replace `YOUR_UBUNTU_USER` with the dashboard account. This entry authorizes the out-of-box Tracee variant only. The existing permissions for the short sensor check remain in place.

```sudoers
YOUR_UBUNTU_USER ALL=(root) NOPASSWD: /usr/bin/python3 -I /opt/detection-lab/demo/kernel_bridge.py collect observe-baseline out-of-box
```

As the regular dashboard account, set Tracee mode to **out-of-box** and run:

```sh
.venv/bin/python demo/dashboard.py runs/m1-baseline-acceptance --manage \
  --kernel-helper /opt/detection-lab/demo/kernel_bridge.py
```

1. Open **Kernel → Live benign observation**, select **Include full defensive scans**, and start. Observe real status and elapsed time in all four tool cards. The scan continues for its actual duration. Use a separate run to check the short sensor-only path.
2. Confirm the audit query follows the recorded benign sensor window, expressed in UTC at `ausearch`'s second resolution. No audit matches can be inconclusive. A running audit daemon does not prove that an applicable rule covered the event.
3. Open each completed or failed tool's logs under `output/baseline-tools/<tool>/` in **Lab Tools → Run artifacts**. Check `status.json`, stdout, stderr, and Rkhunter's run-local scanner log where present. Match the tool record's run ID to `output/manifest.json`. Rkhunter exit `1` can mean warnings or errors and is inconclusive. Host observations do not receive technique-specific detection credit.
4. Start a second full baseline run and stop it while a scanner is active. Verify the interrupted state, retained partial evidence, and that the managed scan and its children exit. If the final bundle is missing, use the runner log for the last observed state. The restricted helper's existing evidence transfer limit is 32 MiB.
5. Confirm the custom BCC outcome and Tracee signature status remain separate. The previous Ubuntu results apply to Phase A. Actual Phase A.2 scan and cancellation acceptance remain pending.
