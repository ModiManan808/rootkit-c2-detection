# Tracee 0.24.1 comparison

The unified CLI can collect fixed benign workloads in both modes. The resulting manifests record benign observation status and are kept separate from specimen attribution. Follow the [Ubuntu validation guide](ubuntu-validation.md#validate-tracee-separately).

Live Tracee trials are pending on the author's isolated Ubuntu VM. Before the offline session, obtain the **0.24.1** release archive for the VM's architecture and its matching checksum file. Check the archive with `sha256sum -c` using that checksum file, then extract it into a lab-local directory. Put the supplied executable on the VM's PATH as `tracee` or set `TRACEE` to its absolute path. [Release assets](https://github.com/aquasecurity/tracee/releases/expanded_assets/v0.24.1) · [Prerequisites](https://aquasecurity.github.io/tracee/v0.24/docs/install/prerequisites/)

## Separate capture windows

Record `tracee --version`, `uname -r`, the specimen fingerprints, actual event selection, and diagnostics for each window. Record BTF and whether Tracee can obtain the required nonzero kallsyms addresses under its effective privileges. A readable kallsyms file full of zero addresses is insufficient. Check the startup diagnostics for dependency or attachment failures and retain the loss information.

```sh
mkdir -p runs/tracee/out-of-box runs/tracee/tuned
TRACEE=${TRACEE:-$(command -v tracee)}
"$TRACEE" --version
uname -r
"$TRACEE" list --wide
sudo test -r /sys/kernel/btf/vmlinux
sudo awk '$1 ~ /[1-9a-fA-F]/ { visible=1; exit } END { exit !visible }' /proc/kallsyms
```

Use the first command for the shipped event selection and the second for the tuned window. Run them separately. JSON output changes only formatting in the out-of-box window. Use the same kernel and unmodified specimen for the comparison.

```sh
sudo "$TRACEE" --output json > runs/tracee/out-of-box/events.jsonl 2> runs/tracee/out-of-box/tracee.log
```

```sh
sudo "$TRACEE" --events default,syscall_hooking,hooked_syscall,hidden_kernel_module --output json > runs/tracee/tuned/events.jsonl 2> runs/tracee/tuned/tracee.log
```

In 0.24.1, the syscall integrity event is `hooked_syscall` and the signature is `syscall_hooking`. The module event is `hidden_kernel_module`. The syscall event uses a syscall-table integrity check. A negative result on the existing kprobe specimen therefore describes this experiment and event selection. [0.24 CLI events](https://aquasecurity.github.io/tracee/v0.24/docs/flags/events.1/) · [0.24 JSON output](https://aquasecurity.github.io/tracee/v0.24/docs/flags/output.1/) · [Pinned event implementations](https://github.com/aquasecurity/tracee/blob/v0.24.1/pkg/events/core.go)

## Import evidence into Word reports

Create `trial.json` beside each actual JSONL export using the fields below. Enter observed values from that window.

| Field | Value |
| --- | --- |
| `mode` | `out-of-box` or `tuned`, matching the report flag |
| `version` | Exact Tracee version `0.24.1` |
| `kernel` | Exact output of `uname -r` |
| `specimen` | Stable identifier from the specimen hashes, identical for both modes |
| `selection` | Actual event selection, including the shipped defaults or the explicit tuned selection |
| `events_file` | JSONL filename beside the manifest, such as `events.jsonl` |
| `btf`, `kallsyms` | JSON booleans for observed access |
| `complete` | JSON boolean. Use true only if the intended trial ran within the verified capture window with successful setup |
| `lost_events` | Observed nonnegative integer, or JSON `null` if unrecorded |

```sh
.venv/bin/python module3-reporting/generate_report.py --output-dir runs/tracee-reports \
  --tracee-out-of-box runs/tracee/out-of-box/trial.json \
  --tracee-tuned runs/tracee/tuned/trial.json
```

Missing trials remain `NOT RUN`. Missing capabilities, incomplete windows or unknown or nonzero losses yield `INCONCLUSIVE`. Generic events are counted separately from specimen-attributed evidence. Even a specimen-attributed syscall-hook event supports only `PARTIAL` because it does not identify the hidden PID. The archived baseline verdicts retain their separate evidence.
