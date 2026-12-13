"""Run a defensive eBPF lifecycle trial with one harmless process."""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from ebpf import preflight

MONITOR = Path(__file__).with_name("lifecycle_monitor.py").resolve()
PROCESS_EVENTS = ("process_fork", "process_exec", "process_exit")
STOP_TIMEOUT = 2
WORKLOAD_TIMEOUT = 5
FINISH_TIMEOUT = 5


class TrialError(Exception):
    """The managed trial could not produce complete telemetry."""


@contextmanager
def managed(command, **streams):
    child = subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL, **streams)
    try:
        yield child
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            if child.poll() is not None:
                break
            try:
                os.killpg(child.pid, sig)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                continue
            break
        if child.poll() is None:
            raise TrialError(f"Could not reap process {child.pid} after shutdown")


def record(line):
    if not line.endswith(b"\n"):
        raise TrialError("Journal contains an incomplete record")
    try:
        row = json.loads(line)
    except (ValueError, UnicodeError) as exc:
        raise TrialError("Journal contains invalid JSON") from exc
    if not isinstance(row, dict) or not isinstance(row.get("event"), str):
        raise TrialError("Journal record is missing an event type")
    return row


def positive_int(value):
    return type(value) is int and value > 0


def journal_prefix(journal):
    try:
        with journal.open("rb") as stream:
            lines = stream.readline(), stream.readline()
    except FileNotFoundError:
        return None
    if all(line.endswith(b"\n") for line in lines):
        return tuple(map(record, lines))
    return None


def wait_ready(child, journal, timeout, started_ns):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise TrialError(f"Monitor exited before readiness (exit {child.returncode})")
        prefix = journal_prefix(journal)
        if prefix:
            start, ready = prefix
            if start["event"] == "trial_start" and ready["event"] == "trial_end":
                raise TrialError("Monitor ended before readiness")
            ts_ns = ready.get("ts_ns")
            if (start["event"] != "trial_start" or ready["event"] != "trial_ready"
                    or not positive_int(ts_ns) or not started_ns <= ts_ns <= time.monotonic_ns()):
                raise TrialError("Journal does not start with a valid trial_start and trial_ready")
            if child.poll() is not None:
                raise TrialError(f"Monitor exited at readiness (exit {child.returncode})")
            return ts_ns
        time.sleep(0.05)
    raise TrialError("Timed out waiting for the journal's trial_ready record")


def startup_error(journal, monitor, status):
    status["monitor_exit_code"] = monitor.returncode
    try:
        prefix = journal_prefix(journal)
    except (OSError, TrialError):
        return None
    if prefix and [row["event"] for row in prefix] == ["trial_start", "trial_end"]:
        end = prefix[1]
        status["trial_end"] = end
        if isinstance(end.get("error"), str) and end["error"]:
            return end["error"]
    return None


def validate_journal(journal, ready_ns, workload, status):
    generations = {}
    end = None
    with journal.open("rb") as stream:
        start = record(stream.readline())
        ready = record(stream.readline())
        if start["event"] != "trial_start" or ready["event"] != "trial_ready" or ready.get("ts_ns") != ready_ns:
            raise TrialError("Journal trial framing changed after readiness")
        for line in stream:
            row = record(line)
            event = row["event"]
            if end is not None or event in ("trial_start", "trial_ready"):
                raise TrialError("Journal contains an unexpected trial record")
            if event == "trial_end":
                end = row
            if event in PROCESS_EVENTS and row.get("pid") == workload["pid"]:
                ts_ns, generation = row.get("ts_ns"), row.get("start_ns")
                if (positive_int(ts_ns) and positive_int(generation)
                        and workload["started_ns"] <= ts_ns <= workload["finished_ns"]):
                    events = generations.setdefault(generation, {})
                    events.setdefault(event, ts_ns)

    if end is None:
        raise TrialError("Journal has no trial_end record")
    status["trial_end"] = end
    if (end.get("status") != "telemetry-valid" or "error" not in end or end["error"] is not None
            or any(type(end.get(key)) is not int or end[key] != 0
                   for key in ("perf_lost", "bpf_failures"))):
        raise TrialError("Monitor did not report an explicit loss-free trial_end")
    for generation, events in generations.items():
        if all(event in events for event in PROCESS_EVENTS):
            fork, execute, exit_ = (events[event] for event in PROCESS_EVENTS)
            if fork <= execute <= exit_:
                status["workload"]["start_generation_ns"] = generation
                return
    raise TrialError("Journal lacks a matching fork, exec and exit for the benign workload")


def observe(output, python, duration, ready_timeout, status, calibration=None):
    journal = output / "trial.jsonl"
    command = [python, "-I", str(MONITOR), str(journal), "--duration", str(duration)]
    if calibration is not None:
        command.extend(("--calibration", str(calibration)))
    with (output / "monitor.stdout.log").open("xb") as stdout, (
        output / "monitor.stderr.log"
    ).open("xb") as stderr:
        started_ns = time.monotonic_ns()
        with managed(command, stdout=stdout, stderr=stderr) as monitor:
            status["monitor_pid"] = monitor.pid
            try:
                try:
                    ready_ns = wait_ready(monitor, journal, ready_timeout, started_ns)
                except TrialError as exc:
                    detail = startup_error(journal, monitor, status)
                    if detail:
                        raise TrialError(f"{exc}. Monitor error: {detail}") from exc
                    raise
                status["ready_ns"] = ready_ns
                workload = {"started_ns": time.monotonic_ns()}
                status["workload"] = workload
                with managed([python, "-I", "-c", "pass"]) as child:
                    workload["pid"] = child.pid
                    deadline = time.monotonic() + WORKLOAD_TIMEOUT
                    while child.poll() is None:
                        if monitor.poll() is not None:
                            raise TrialError("Monitor exited during the benign workload")
                        if time.monotonic() >= deadline:
                            raise TrialError("Benign workload timed out")
                        time.sleep(0.05)
                    workload.update(finished_ns=time.monotonic_ns(), exit_code=child.returncode)
                    if child.returncode != 0:
                        raise TrialError(f"Benign workload failed (exit {child.returncode})")
                finish_ns = ready_ns + duration * 1_000_000_000
                remaining = max(0, finish_ns - time.monotonic_ns()) / 1e9
                monitor.wait(timeout=remaining + FINISH_TIMEOUT)
                stopped_ns = time.monotonic_ns()
                status["monitor_exit_code"] = monitor.returncode
                validate_journal(journal, ready_ns, workload, status)
                if monitor.returncode != 0:
                    raise TrialError(f"Monitor failed (exit {monitor.returncode})")
                if stopped_ns < finish_ns:
                    raise TrialError("Monitor exited before the configured observation window elapsed")
            except subprocess.TimeoutExpired as exc:
                raise TrialError("Monitor did not finish before the completion deadline") from exc


def save(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def run(output, duration, ready_timeout, preflight_only=False, *, calibration=None):
    output.mkdir(parents=True)
    status = {"status": "inconclusive", "mode": "preflight" if preflight_only else "benign"}
    code = 1
    try:
        checks = preflight.check()
        save(output / "preflight.json", checks)
        if checks["errors"]:
            status.update(status="not-run", reason="; ".join(checks["errors"]))
        elif preflight_only:
            status["status"] = "preflight-passed"
            code = 0
        else:
            observe(output, checks["python"], duration, ready_timeout, status, calibration)
            status["status"] = "telemetry-valid"
            code = 0
    except KeyboardInterrupt:
        status.update(status="inconclusive", reason="Interrupted before trial completion")
        code = 130
    except (OSError, TrialError) as exc:
        status["reason"] = str(exc)
    finally:
        save(output / "status.json", status)
    print(f"{status['status']} ({output / 'status.json'})")
    if "reason" in status:
        print(status["reason"], file=sys.stderr)
        if "monitor_pid" in status:
            print(f"Monitor diagnostics: {output / 'monitor.stderr.log'}", file=sys.stderr)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for the journal, logs and status")
    parser.add_argument("--duration", type=int, default=10)
    parser.add_argument("--ready-timeout", type=int, default=30)
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()
    if args.duration <= 0 or args.ready_timeout <= 0:
        parser.error("timing options must be positive")

    interrupted = False

    def interrupt(signum, frame):
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            raise KeyboardInterrupt

    handlers = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        return run(args.output.resolve(), args.duration, args.ready_timeout, args.preflight_only)
    except OSError as exc:
        parser.exit(1, f"Cannot write lifecycle evidence: {exc}\n")
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    raise SystemExit(main())
