"""Fixed defensive baseline operations for the administrator-installed kernel helper."""

import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone

from detection.experiment_analysis import baseline_observations
from detection.run_manifest import utc, write_json
from detection.tracee_observe import tail
from ebpf.run_lifecycle import managed

TOOLS = ("auditd", "chkrootkit", "rkhunter")
SYSTEM_PATH = "/usr/sbin:/usr/bin"


def audit_time(stamp):
    return datetime.fromisoformat(stamp).astimezone(timezone.utc).strftime("%m/%d/%Y %H:%M:%S").split()


def command_for(tool, directory, window):
    name = "ausearch" if tool == "auditd" else tool
    binary = shutil.which(name, path=SYSTEM_PATH)
    if not binary:
        return None
    if tool == "auditd":
        return [binary, "--input-logs", "-k", "module_load", "--start", *audit_time(window[0]), "--end", *audit_time(window[1])]
    if tool == "rkhunter":
        return [binary, "--check", "--sk", "--nocolors", "--nomow", "--logfile", str(directory / "scanner.log")]
    return [binary]


def execute(run, tool, window, progress):
    directory = run.root / "baseline-tools" / tool
    directory.mkdir(parents=True)
    stdout, stderr = directory / "stdout.log", directory / "stderr.log"
    command = command_for(tool, directory, window)
    record = dict(tool=tool, run_id=run.data["id"], source="live benign baseline", readiness="unavailable",
                  status="not-run", command=command, observation_window=list(window) if tool == "auditd" else None,
                  started_at=None, ended_at=None, elapsed=None, exit_code=None,
                  scope="Host-level observations only. No technique-specific verdict.")
    started = None

    def emit():
        if started is not None and record["ended_at"] is None:
            record["elapsed"] = round(time.monotonic() - started, 2)
        if progress:
            preview = tail(stdout, 1024) + b"\n" + tail(stderr, 1024)
            progress({**record, "preview": preview.strip().decode("utf-8", errors="replace")})

    try:
        if not command:
            record["reason"] = "Required executable is unavailable."
            return record
        env = dict(os.environ, LC_ALL="C", TZ="UTC", PATH=SYSTEM_PATH)
        if tool == "auditd":
            auditctl = shutil.which("auditctl", path=SYSTEM_PATH)
            if not auditctl:
                record["reason"] = "auditctl is unavailable. Audit service readiness is unknown."
                return record
            check = subprocess.run([auditctl, "-s"], capture_output=True, timeout=10, env=env)
            (directory / "readiness.log").write_bytes(check.stdout + check.stderr)
            if check.returncode or not re.search(rb"^pid\s+[1-9]\d*\s*$", check.stdout, re.M):
                record["reason"] = "Audit status did not establish an active daemon. See readiness.log."
                return record
        record.update(readiness="executable available", status="running", started_at=utc())
        if tool == "auditd":
            record["readiness"] = "audit daemon active"
        started = time.monotonic()
        with stdout.open("xb") as out, stderr.open("xb") as err:
            with managed(command, stdout=out, stderr=err, env=env, cwd=directory) as child:
                emit()
                while child.poll() is None:
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        emit()
                record["exit_code"] = child.returncode
                record.update(elapsed=round(time.monotonic() - started, 2), ended_at=utc())
        if record["exit_code"] == 0 and stdout.stat().st_size:
            result = baseline_observations({tool: stdout})[tool]
            record.update(status="completed", indicators=result.get("indicators"), reason=result["reason"])
        elif record["exit_code"] == 0 or (record["exit_code"] == 1 and tool in {"auditd", "rkhunter"}):
            record.update(status="inconclusive", reason="Output or exit status does not establish an unambiguous result. Review the saved logs.")
            if stdout.stat().st_size:
                record["indicators"] = baseline_observations({tool: stdout})[tool].get("indicators")
        else:
            record.update(status="failed", reason=f"Tool exited with code {record['exit_code']}.")
    except KeyboardInterrupt:
        record.update(status="interrupted", reason="Stopped by the operator.")
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        record.update(status="failed", reason=str(exc))
    finally:
        if started is not None and record["ended_at"] is None:
            record["elapsed"] = round(time.monotonic() - started, 2)
            record["ended_at"] = utc()
        status = directory / "status.json"
        write_json(status, record)
        run.register(f"baseline-{tool}", status)
        emit()
    return record


def collect(run, window, progress):
    for tool in TOOLS:
        result = execute(run, tool, window, progress)
        stage = {"completed": "PASS", "not-run": "NOT RUN"}.get(result["status"], "INCONCLUSIVE")
        run.stage("baseline-" + tool, stage, result["reason"])
