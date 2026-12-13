"""Record a finite Linux cross-view lifecycle trial to a fresh JSONL ledger."""

import argparse
import json
import platform
import sys
import time
from ctypes import c_int
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.calibration import DEFAULT_CONFIG, setting
from detection.lifecycle import ModuleLedger, ModuleVisibilityTiming, ProcessLedger

NS_PER_SECOND = 1_000_000_000
EVENT_TYPES = ("module_load", "module_free", "process_fork", "process_exec", "process_exit")
HOOKS = (
    ("module_free", "on_module_free"),
    ("sched_process_exit", "on_process_exit"),
    ("sched_process_exec", "on_process_exec"),
    ("module_load", "on_module_load"),
    ("sched_process_fork", "on_process_fork"),
)


def load_grace_ms(path: Path, sample_ms: int, provenance: dict | None = None) -> int:
    return setting(path, "module", "grace_ms", 2000, sample_ms=sample_ms, provenance=provenance)


def trial(journal, duration: int, sample_ms: int, grace_ms: int, measure_module: str | None = None,
          *, calibration: dict | None = None) -> bool:
    def write(row):
        print(json.dumps(row, sort_keys=True), file=journal, flush=True)

    start = {
        "event": "trial_start", "kernel": platform.release(), "sample_ms": sample_ms,
        "module_grace_ms": grace_ms, "measure_module": measure_module,
    }
    if calibration is not None:
        start["module_calibration"] = calibration
    write(start)
    lost_events = 0
    failures = 0
    error = None
    failure_stage = None
    stage = "bcc-import"
    try:
        from bcc import BPF

        stage = "bcc-initialize"
        bpf = BPF(src_file=str(Path(__file__).with_name("lifecycle.bpf.c")))
        stage = "attach"
        modules = ModuleLedger(grace_ms * 1_000_000)
        timing = ModuleVisibilityTiming(measure_module) if measure_module else None
        processes = ProcessLedger()
        pending = []

        def receive(cpu, data, size):
            nonlocal failures
            try:
                event = bpf["events"].event(data)
                kind = EVENT_TYPES[event.type]
                fields = {"module": event.module.decode()} if kind.startswith("module_") else {
                    "pid": event.pid, "start_ns": event.start_ns,
                }
                pending.append({"event": kind, "ts_ns": event.ts_ns, **fields})
            except (IndexError, UnicodeError):
                failures += 1

        def lost(count):
            nonlocal lost_events
            lost_events += count

        def drain():
            bpf.perf_buffer_poll(timeout=0)
            for row in sorted(pending, key=lambda item: item["ts_ns"]):
                if "module" in row:
                    modules.observe(row["module"], row["event"], row["ts_ns"])
                else:
                    processes.observe(row["pid"], row["start_ns"], row["event"], row["ts_ns"])
                write(row)
            pending.clear()

        bpf["events"].open_perf_buffer(receive, page_cnt=64, lost_cb=lost)
        for hook, handler in HOOKS:
            bpf.attach_raw_tracepoint(tp=hook, fn_name=handler)
        write({"event": "trial_ready", "ts_ns": time.monotonic_ns()})
        stage = "observe"
        deadline = time.monotonic_ns() + duration * NS_PER_SECOND
        next_sample = 0
        while time.monotonic_ns() < deadline:
            bpf.perf_buffer_poll(timeout=min(100, sample_ms))
            if lost_events or failures:
                break
            now = time.monotonic_ns()
            if now < next_sample:
                continue
            proc = {line.split()[0] for line in Path("/proc/modules").read_text().splitlines() if line}
            sysfs = {entry.name for entry in Path("/sys/module").iterdir()}
            proc_pids = {int(entry.name) for entry in Path("/proc").iterdir() if entry.name.isdecimal()}
            task_view = {(key.pid, key.start_ns) for key in bpf["tasks"].keys()}
            drain()
            if lost_events or failures or bpf["failures"][c_int(0)].value:
                break
            for row in modules.reconcile(proc, sysfs, now):
                write(row)
            if timing:
                settled = timing.sample(modules.latest.get(timing.name), proc, sysfs, now)
                if settled:
                    write(settled)
            for row in processes.reconcile(task_view, proc_pids, now):
                write(row)
            next_sample = now + sample_ms * 1_000_000
        for hook, _ in reversed(HOOKS):
            bpf.detach_raw_tracepoint(hook)
        drain()
        failures += bpf["failures"][c_int(0)].value
    except KeyboardInterrupt:
        error = "interrupted before the trial completed"
    except Exception as exc:
        error = str(exc) or type(exc).__name__
        failure_stage = stage
    valid = not (error or lost_events or failures)
    end = {
        "event": "trial_end",
        "ts_ns": time.monotonic_ns(),
        "status": "telemetry-valid" if valid else "telemetry-invalid/inconclusive",
        "perf_lost": lost_events, "bpf_failures": failures, "error": error,
    }
    if failure_stage:
        end["failure_stage"] = failure_stage
    write(end)
    return valid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--duration", type=int, default=120, help="trial length in seconds")
    parser.add_argument("--sample-ms", type=int, default=250)
    parser.add_argument("--module-grace-ms", type=int, help="override calibrated or default grace")
    parser.add_argument("--calibration", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--measure-module", help="record stable visibility and absence timing for a benign module")
    parser.add_argument("--demo", action="store_true", help="narrate the monitor's observations and trial outcome")
    args = parser.parse_args()
    if min(args.duration, args.sample_ms) <= 0 or (args.module_grace_ms is not None and args.module_grace_ms <= 0):
        parser.error("timing options must be positive")
    if args.demo:
        from demo import presentation

        presentation.phase(
            "Comparing kernel events with the normal system listings",
            "We'll check whether a process or module that is still expected to be present is missing from a listing.",
        )
    try:
        calibration = {}
        if args.module_grace_ms is not None:
            grace_ms, context = args.module_grace_ms, "explicit setting"
            calibration["source"] = "explicit"
        elif args.demo:
            grace_ms, context = presentation.load_setting(load_grace_ms, args.calibration, args.sample_ms, calibration)
        else:
            grace_ms = load_grace_ms(args.calibration, args.sample_ms, calibration)
        if args.demo:
            print(f"Allowing {grace_ms} ms for module listings to catch up ({context}).", flush=True)
        with args.journal.open("x", encoding="utf-8", newline="\n") as journal:
            valid = trial(journal, args.duration, args.sample_ms, grace_ms, args.measure_module, calibration=calibration)
        if not valid:
            if args.demo:
                presentation.result("The monitoring data was incomplete. The saved log has the reason.", "INCONCLUSIVE")
                parser.exit(1)
            parser.exit(1, f"Telemetry invalid or inconclusive. See {args.journal}\n")
        if args.demo:
            from collections import Counter

            with args.journal.open(encoding="utf-8") as journal:
                counts = Counter(json.loads(line)["event"] for line in journal)
            modules = counts["hidden_module_candidate"]
            processes = counts["hidden_process_candidate"]
            presentation.result(f"Found {modules} possible module discrepancies and {processes} possible process discrepancies.")
            return
    except (OSError, ValueError) as exc:
        if args.demo:
            presentation.result("The monitor could not finish its review.", "INCONCLUSIVE")
        parser.exit(1, f"Cannot start lifecycle trial: {exc}\n")
    print(f"Telemetry valid. Review observations in {args.journal}")


if __name__ == "__main__":
    main()
