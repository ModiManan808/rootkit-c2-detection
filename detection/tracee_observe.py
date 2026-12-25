"""Observe a fixed benign workload using a locally installed Tracee."""

import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import time
from http.client import HTTPConnection, HTTPException
from pathlib import Path

from detection.run_manifest import utc
from ebpf.run_lifecycle import TrialError, managed

VERSION = "0.24.1"
TUNED = ("syscall_hooking", "hooked_syscall", "hidden_kernel_module")
METRICS = ("lostevents_total", "write_lostevents_total", "errors_total")


def probe(binary, mode):
    info = {"mode": mode, "kernel": platform.release(), "version": None, "btf": None, "kallsyms": None}
    if platform.system() != "Linux":
        return info, "Tracee observation requires Linux."
    binary = shutil.which(binary)
    if binary is None:
        return info, "Tracee executable unavailable."
    info["binary"] = str(Path(binary).resolve())
    try:
        info["version_command"] = "version"
        try:
            version = subprocess.check_output([info["binary"], "version"], text=True, stderr=subprocess.STDOUT, timeout=5)
        except subprocess.CalledProcessError as exc:
            if not re.search(r"(unknown command|unexpected argument|unrecognized argument)[^\n]*\bversion\b",
                             exc.output or "", re.IGNORECASE):
                raise
            info["version_command"] = "--version"
            version = subprocess.check_output([info["binary"], "--version"], text=True, stderr=subprocess.STDOUT, timeout=5)
        info["version_output"] = version.strip()
        match = re.search(r"^\s*(?:tracee\s+)?(?:version[:\s]+)?v?(\d+\.\d+\.\d+)\s*$",
                          version, re.IGNORECASE | re.MULTILINE)
        info["version"] = match[1] if match else None
        if info["version"] != VERSION:
            return info, f"Expected Tracee {VERSION}, got {version.strip()}."
        if mode == "tuned":
            listing = subprocess.check_output([info["binary"], "list", "--wide"], text=True,
                                              stderr=subprocess.STDOUT, timeout=10)
            info["listed_tuned_events"] = [event for event in TUNED if event in listing.split()]
            if len(info["listed_tuned_events"]) != len(TUNED):
                return info, "Tracee did not list all requested tuned events."
        info["btf"] = os.access("/sys/kernel/btf/vmlinux", os.R_OK)
        with Path("/proc/kallsyms").open(encoding="ascii", errors="replace") as symbols:
            info["kallsyms"] = any(line.split()[0].strip("0") for line in symbols if line.strip())
    except (OSError, subprocess.SubprocessError) as exc:
        output = getattr(exc, "output", None)
        return info, f"Tracee prerequisite check failed: {exc}" + (f" — {output.strip()}" if output else "")
    if not (info["btf"] and info["kallsyms"]):
        info["capability_note"] = "Kernel integrity event coverage is unverified with these BTF/kallsyms checks."
    if os.geteuid() != 0:
        return info, "Tracee observation requires the VM's elevated privileges."
    return info, None


def owns_listener(pid, port):
    address = f"0100007F:{port:04X}"
    try:
        rows = Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]
        sockets = {f"socket:[{fields[9]}]" for line in rows if len(fields := line.split()) > 9
                   and fields[1] == address and fields[3] == "0A"}
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                if os.readlink(fd) in sockets:
                    return True
            except FileNotFoundError:
                continue
    except OSError:
        pass
    return False


def scrape(port):
    connection = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        connection.request("GET", "/metrics")
        response = connection.getresponse()
        if response.status != 200:
            raise TrialError(f"Tracee metrics returned HTTP {response.status}")
        data = response.read(2_000_001)
        if len(data) > 2_000_000:
            raise TrialError("Tracee metrics response exceeded the collection limit")
        return data
    finally:
        connection.close()


def counter_delta(before, after):
    counts = []
    for raw in (before, after):
        sample = {}
        for line in raw.decode("ascii", errors="replace").splitlines():
            fields = line.split()
            if len(fields) != 2 or not fields[0].startswith("tracee_ebpf_"):
                continue
            name = fields[0].removeprefix("tracee_ebpf_")
            if name in METRICS:
                if name in sample or re.fullmatch(r"[0-9]+", fields[1]) is None:
                    return None
                sample[name] = int(fields[1])
        if sample.keys() != set(METRICS):
            return None
        counts.append(sample)
    delta = {key: counts[1][key] - counts[0][key] for key in METRICS}
    return delta if min(delta.values()) >= 0 else None


def matches_workload(row, pid, parent_pid):
    return (row.get("eventName") == "sched_process_exec" and row.get("hostProcessId") == pid
            and row.get("hostParentProcessId") == parent_pid and row.get("processName") == "true")


def workload_event(path, pid, parent_pid):
    from detection.adapters.tracee_adapter import events

    match = None
    for number, row in events(path, closed=True):
        if matches_workload(row, pid, parent_pid):
            match = number
    return match


def wait_ready(child, port, timeout, *, progress=None):
    deadline = time.monotonic() + timeout
    next_update = 0
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise TrialError(f"Tracee exited before readiness (exit {child.returncode})")
        if owns_listener(child.pid, port):
            try:
                return scrape(port)
            except (OSError, HTTPException, TrialError):
                pass
        if progress is not None and time.monotonic() >= next_update:
            progress("Waiting for Tracee readiness")
            next_update = time.monotonic() + 0.5
        time.sleep(0.1)
    raise TrialError("Timed out waiting for the managed Tracee metrics listener")


def tail(path, limit):
    try:
        with path.open("rb") as stream:
            offset = max(0, stream.seek(0, os.SEEK_END) - limit)
            stream.seek(offset)
            chunk = stream.read(limit)
    except OSError:
        return b""
    return chunk.partition(b"\n")[2] if offset else chunk


def live_workload(path, pid, parent_pid):
    for line in reversed(tail(path, 128 * 1024).split(b"\n")[:-1]):
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if isinstance(row, dict) and matches_workload(row, pid, parent_pid):
            stamp = row.get("timestamp")
            return {"type": row["eventName"], "pid": pid, "recorded_ns": str(stamp) if type(stamp) is int else None,
                    "seen_at": utc()}
    return None


def collect(directory, binary, mode, duration, ready_timeout, *, progress=None):
    directory.mkdir(parents=True)
    started = time.monotonic() if progress is not None else None
    collection_started = None
    conventional = independent = None
    events_path = directory / "events.jsonl"
    log_path = directory / "tracee.log"

    def publish(phase):
        if progress is not None:
            diagnostics = tail(log_path, 2048).decode("utf-8", errors="replace")
            progress(dict(phase=phase, elapsed=round(time.monotonic() - started, 2), at=utc(),
                          conventional=conventional, independent=independent, diagnostics=diagnostics))

    publish("Checking Tracee prerequisites")
    info, reason = probe(binary, mode)
    info.update(kind="benign", status="NOT RUN", complete=False, lost_events=None,
                events_file="events.jsonl", reason=reason)
    try:
        if reason:
            return info
        with socket.socket() as address:
            address.bind(("127.0.0.1", 0))
            port = address.getsockname()[1]
        selection = ["--events", ",".join(("default", *TUNED))] if mode == "tuned" else []
        command = [info["binary"], *selection, "--output", "json", "--server",
                   f"http-address=127.0.0.1:{port}", "--server", "metrics"]
        info.update(status="INCONCLUSIVE", command=command,
                    selection=selection[-1] if selection else "shipped defaults")
        publish("Starting Tracee")
        collection_started = time.monotonic()
        info["started_at"] = utc()
        with events_path.open("xb") as raw, log_path.open("xb") as log:
            with managed(command, stdout=raw, stderr=log, cwd=directory) as child:
                before = wait_ready(child, port, ready_timeout, progress=publish if progress is not None else None)
                publish("Collector ready")
                (directory / "metrics-before.txt").write_bytes(before)
                with managed(["/usr/bin/true"]) as workload:
                    conventional = dict(pid=workload.pid, command="/usr/bin/true", started_at=utc())
                    publish("Running the benign process")
                    exit_code = workload.wait(timeout=5)
                    conventional.update(exit_code=exit_code, exited_at=utc())
                    if exit_code != 0:
                        raise TrialError("Tracee benign workload failed")
                    info.update(workload_pid=workload.pid, workload_parent_pid=os.getpid())
                deadline = time.monotonic() + duration
                next_update = 0
                while time.monotonic() < deadline:
                    if child.poll() is not None:
                        raise TrialError(f"Tracee exited during collection (exit {child.returncode})")
                    if progress is not None and time.monotonic() >= next_update:
                        independent = independent or live_workload(events_path, workload.pid, info["workload_parent_pid"])
                        publish("Collecting Tracee events")
                        next_update = time.monotonic() + 0.5
                    time.sleep(min(0.1, max(0, deadline - time.monotonic())))
                if not owns_listener(child.pid, port):
                    raise TrialError("The managed Tracee metrics listener stopped")
                after = scrape(port)
                (directory / "metrics-after.txt").write_bytes(after)
                if child.poll() is not None:
                    raise TrialError(f"Tracee exited before requested shutdown (exit {child.returncode})")
                child.send_signal(signal.SIGINT)
                publish("Waiting for Tracee shutdown")
                child.wait(timeout=8)
            info["exit_code"] = child.returncode
        info["workload_line"] = workload_event(events_path, info["workload_pid"], info["workload_parent_pid"])
        info["counter_delta"] = delta = counter_delta(before, after)
        if delta is not None:
            info["lost_events"] = delta["lostevents_total"] + delta["write_lostevents_total"]
        info["complete"] = child.returncode == 0 and info["workload_line"] is not None
        if not info["complete"] or delta is None or any(delta.values()):
            info["reason"] = "Tracee workload coverage, shutdown, or counter integrity was incomplete."
        else:
            info["status"] = "NOT APPLICABLE"
            info["reason"] = "Benign workload observed in the measured window. No specimen was exercised."
    except KeyboardInterrupt:
        info.update(status="INCONCLUSIVE", reason="Tracee collection interrupted.")
        raise
    except (OSError, ValueError, HTTPException, subprocess.SubprocessError, TrialError) as exc:
        info.update(status="INCONCLUSIVE", reason=str(exc))
    finally:
        if collection_started is not None:
            info.update(ended_at=utc(), elapsed=round(time.monotonic() - collection_started, 2))
        (directory / "trial.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
        if progress is not None:
            if independent is None and info.get("workload_line") is not None:
                independent = live_workload(events_path, info["workload_pid"], info["workload_parent_pid"])
            publish("Collection finished")
    return info
