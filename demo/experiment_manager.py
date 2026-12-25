"""Run the lab's fixed defensive workflows under the dashboard account."""

import json
import os
import re
import signal
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from threading import RLock, Thread
from uuid import uuid4

from demo.kernel_bridge import BASELINE_PROGRESS, TRACEE_PROGRESS
from detection.baseline_live import TOOLS as BASELINE_TOOLS
from detection.lab_network import lab_pair
from detection.tracee_observe import tail

DEFAULTS = {
    "source": "192.168.206.130", "endpoint": "192.168.206.129", "interface": "ens33",
    "subnet": "192.168.206.0/24", "port": 8765, "evidence_dir": "experiments",
    "suricata_config": "/etc/suricata/suricata.yaml", "suricata_rules": "/var/lib/suricata/rules/suricata.rules",
    "review": "", "tracee": "out-of-box", "normalize": True,
}
MODES = ("network-preflight", "network-archive", "network-live", "network-localhost", "kernel-preflight", "kernel-archive", "kernel-observe", "kernel-baseline")
ACTIVE = {"running", "waiting", "stopping"}
ARTIFACTS = {".docx", ".log", ".csv", ".json", ".jsonl", ".yaml", ".rules", ".pcap", ".txt", ".zeek"}


def now():
    return datetime.now(timezone.utc).isoformat()


def save(path, data):
    pending = path.with_suffix(".pending")
    pending.write_text(json.dumps(data, indent=2), encoding="utf-8")
    pending.replace(path)


def read_available(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, PermissionError, json.JSONDecodeError):
        # Runners publish some artifacts before finalizing them.
        return None


def readiness_view(data, state):
    checks = {name: {"status": value["status"], "reason": value.get("reason") or value.get("detail")}
              for name, value in (data.get("stages", data) if data else {}).items() if name != "preflight"}
    ready = sum(check["status"] in {"PASS", "READY FOR OBSERVATION"} for check in checks.values())
    execution = ("completed" if data and state == "inconclusive" else state)
    if execution in {"failed", "interrupted"}:
        summary = "Readiness unresolved"
    elif execution != "completed":
        summary = "Readiness not established"
    elif checks and ready == len(checks):
        summary = "All prerequisites ready"
    elif ready:
        summary = "Partial readiness"
    elif checks:
        summary = "Inconclusive readiness"
    else:
        summary = "Readiness not established"
    return {"execution": execution, "summary": summary, "checks": checks}


def settings(body):
    if not isinstance(body, dict) or body.keys() - DEFAULTS.keys():
        raise ValueError("Unknown settings.")
    value = dict(DEFAULTS, **body)
    if not isinstance(value["subnet"], str):
        raise ValueError("Invalid lab subnet.")
    lab_pair(value["source"], value["endpoint"], value["subnet"])
    for key in ("interface", "evidence_dir"):
        item = value[key]
        if not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", item):
            raise ValueError(f"Invalid {key}.")
    if type(value["port"]) is not int or not 1024 <= value["port"] <= 65535 or type(value["normalize"]) is not bool:
        raise ValueError("Invalid port or checksum setting.")
    if value["tracee"] not in ("", "out-of-box", "tuned"):
        raise ValueError("Unknown Tracee mode.")
    for key, prefix, suffix in (
        ("suricata_config", "/etc/suricata", ".yaml"),
        ("suricata_rules", "/var/lib/suricata/rules", ".rules"),
        ("review", "/etc/suricata", ".json"),
    ):
        item = value[key]
        if key == "review" and item == "":
            continue
        if not isinstance(item, str) or len(item) > 250 or not re.fullmatch(r"/[A-Za-z0-9_./-]+", item):
            raise ValueError(f"Invalid {key}.")
        path = PurePosixPath(item)
        if ".." in path.parts or not path.is_relative_to(prefix) or path.suffix != suffix:
            raise ValueError(f"{key} must be a {suffix} file under {prefix}.")
        if os.name == "posix" and not Path(item).resolve().is_relative_to(prefix):
            raise ValueError(f"{key} resolves outside its configuration directory.")
    return value


class Experiments:
    def __init__(self, root, project, kernel_helper=None):
        self.root, self.project = root.resolve(), project.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = RLock()
        self.token = uuid4().hex
        self.active = None
        self.kernel_helper = kernel_helper
        self.settings_file = self.root / "settings.json"
        self.config = settings(json.loads(self.settings_file.read_text(encoding="utf-8"))) if self.settings_file.is_file() else settings({})
        self.jobs = {}
        self.lease = (self.root / ".manager.lock").open("a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self.lease.seek(0)
                msvcrt.locking(self.lease.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.lease.close()
            raise ValueError("A dashboard already owns this evidence directory.") from None
        for path in self.root.glob("*/*/job.json"):
            if not path.resolve().is_relative_to(self.root):
                continue
            job = json.loads(path.read_text(encoding="utf-8"))
            if job["id"] != path.parent.name or not re.fullmatch(r"[0-9a-f]{32}", job["id"]):
                continue
            self.jobs[job["id"]] = path.parent, job
            if job["state"] in ACTIVE:
                job.update(state="interrupted", detail="Previous dashboard stopped before completion.", finished=now())
                save(path, job)

    def folder(self, key):
        if not isinstance(key, str) or key not in self.jobs:
            raise ValueError("Select an existing experiment.")
        return self.jobs[key]

    def command(self, directory, job, report=False):
        out, config, mode = directory / "output", job["settings"], job["mode"]
        pipeline = [sys.executable, "-u", str(self.project / "run_pipeline.py")]
        if report:
            source = out / "analysis" if mode.startswith("network-") else out
            if mode.endswith("preflight") or not (read_available(source / "manifest.json") or {}).get("ended_at"):
                raise ValueError("This experiment has no completed evidence manifest for reporting.")
            return pipeline + ["report", str(directory / "report"), "--from-run", str(source)]
        if mode.startswith("kernel-"):
            kind = {"kernel-preflight": "preflight", "kernel-archive": "replay", "kernel-observe": "observe",
                    "kernel-baseline": "observe-baseline"}[mode]
            if mode == "kernel-baseline" and not self.kernel_helper:
                raise ValueError("The full defensive baseline requires the installed restricted kernel helper.")
            if self.kernel_helper and kind != "replay":
                return [sys.executable, "-u", "-m", "demo.kernel_bridge", "receive", kind, config["tracee"] or "none",
                        "--helper", str(self.kernel_helper), "--output", str(out)]
            args = pipeline + [kind, str(out)]
            if config["tracee"] and kind != "replay":
                args += ["--tracee", config["tracee"]]
            return args
        profile = ["--suricata-config", config["suricata_config"], "--suricata-rules", config["suricata_rules"]]
        if config["review"]:
            profile += ["--review", config["review"]]
        if mode == "network-preflight":
            return [sys.executable, "-u", "-m", "demo.tool_readiness", str(out), *profile,
                    "--source", config["source"], "--endpoint", config["endpoint"],
                    "--interface", config["interface"], "--port", str(config["port"]), "--subnet", config["subnet"]]
        args = [sys.executable, "-u", str(self.project / "demo/run_module2_demo.py"), str(out), "--observe", *profile]
        if mode == "network-live":
            args += ["--mode", "distributed", "--automatic", "--managed-capture", "--source", config["source"],
                     "--endpoint", config["endpoint"], "--interface", config["interface"], "--port", str(config["port"]),
                     "--subnet", config["subnet"]]
            if config["normalize"]:
                args.append("--normalize-checksums")
        if mode == "network-localhost":
            args += ["--mode", "live"]
            if sys.platform == "linux":
                args.append("--managed-capture")
                if config["normalize"]:
                    args.append("--normalize-checksums")
        return args

    def action(self, body):
        if not isinstance(body, dict) or body.keys() - {"action", "id", "mode", "settings"}:
            raise ValueError("Invalid dashboard action.")
        operation = body.get("action")
        with self.lock:
            if operation == "settings":
                if self.active:
                    raise ValueError("Wait for the active experiment before changing settings.")
                self.config = settings(body.get("settings"))
                save(self.settings_file, self.config)
                return {}
            if operation == "create":
                mode = body.get("mode")
                if mode not in MODES:
                    raise ValueError("Select a defensive experiment type.")
                key = uuid4().hex
                directory = (self.root / self.config["evidence_dir"] / key).resolve()
                if not directory.is_relative_to(self.root):
                    raise ValueError("Evidence directory escaped the workspace.")
                directory.mkdir(parents=True)
                job = {"id": key, "mode": mode, "state": "created", "settings": dict(self.config), "created": now()}
                save(directory / "job.json", job)
                self.jobs[key] = directory, job
                return {"id": key}
            key = body.get("id")
            directory, job = self.folder(key)
            if operation in ("continue", "stop"):
                if not self.active or self.active[0] != key or job["state"] not in {"running", "waiting"}:
                    raise ValueError("The selected experiment has no active stage.")
                child = self.active[1]
                if operation == "continue":
                    if job["state"] != "waiting":
                        raise ValueError("The selected experiment is not waiting for input.")
                    child.stdin.write("\n")
                    child.stdin.flush()
                    job.update(state="running", detail=None)
                else:
                    job.update(state="stopping", detail="Waiting for runner cleanup.")
                    self.interrupt(child)
                save(directory / "job.json", job)
                return {"id": key}
            if operation not in ("start", "report") or self.active:
                raise ValueError("Another experiment is active or the action is unsupported.")
            report = operation == "report"
            if (report and (job["state"] not in {"completed", "inconclusive", "failed", "interrupted"} or (directory / "report").exists())
                    or not report and job["state"] != "created"):
                raise ValueError("The experiment state does not allow this action.")
            command = self.command(directory, job, report)
            if report:
                job["observation"] = {key: job.get(key) for key in ("state", "started", "finished", "detail", "exit")}
            env = dict(os.environ, LAB_MANAGED_STAGE="1", PYTHONIOENCODING="utf-8")
            child = subprocess.Popen(command, cwd=self.project, env=env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                     errors="replace", start_new_session=os.name != "nt",
                                     creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0)
            self.active = key, child
            job.update(state="running", activity=operation, command=command, started=now(), detail=None)
            save(directory / "job.json", job)
            Thread(target=self.collect, args=(directory, job, child), daemon=True).start()
            return {"id": key}

    def collect(self, directory, job, child):
        diagnostic = None
        try:
            name = "report.log" if job["activity"] == "report" else "runner.log"
            with child.stdout, (directory / name).open("x", encoding="utf-8") as log:
                for line in child.stdout:
                    log.write(line)
                    log.flush()
                    if (line.startswith("Demonstration could not finish:")
                            or job["mode"].startswith("kernel-") and line.startswith("Kernel observation could not finish:")):
                        diagnostic = line.partition(":")[2].strip()
                    with self.lock:
                        if job["mode"] == "kernel-baseline" and job["activity"] == "start":
                            for marker in (BASELINE_PROGRESS, TRACEE_PROGRESS):
                                if line.startswith(marker):
                                    try:
                                        snapshot = json.loads(line[len(marker):])
                                    except ValueError:
                                        break
                                    if isinstance(snapshot, dict):
                                        tool = snapshot.get("tool") if marker == BASELINE_PROGRESS else "tracee"
                                        if tool in ("tracee", "bcc", *BASELINE_TOOLS):
                                            save(directory / f"live-{tool}.json", snapshot)
                                    break
                        if line.startswith("LAB_PAUSE ") and job["state"] == "running":
                            job.update(state="waiting", detail=line.removeprefix("LAB_PAUSE ").strip())
                            save(directory / "job.json", job)
            code = child.wait()
        except OSError:
            self.interrupt(child)
            code = child.wait()
        finally:
            child.stdin.close()
        with self.lock:
            if job["activity"] == "report":
                manifest = read_available(directory / "report/manifest.json")
            else:
                manifest = (read_available(directory / "output/manifest.json")
                            or read_available(directory / "output/analysis/manifest.json"))
            if job["state"] == "stopping" or code in (130, -signal.SIGTERM, -signal.SIGINT):
                state = "interrupted"
            elif code == 0:
                state = "completed"
            elif manifest and manifest.get("status") == "INCONCLUSIVE":
                state = "inconclusive"
            elif manifest and manifest.get("status") == "PASS" and job["mode"] in {"network-live", "network-localhost"} and job["activity"] == "start":
                state = "inconclusive"
            else:
                state = "failed"
            job.update(state=state, exit=code, finished=now(), detail=diagnostic if state == "failed" else None)
            save(directory / "job.json", job)
            self.active = None

    @staticmethod
    def interrupt(child):
        if child.poll() is not None:
            return
        try:
            child.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
        except OSError:
            child.terminate()

        def deadline():
            try:
                child.wait(timeout=18)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    child.kill()
                else:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

        Thread(target=deadline, daemon=True).start()

    def close(self):
        with self.lock:
            active = self.active
            if active:
                self.interrupt(active[1])
        if active:
            active[1].wait(timeout=22)
        self.lease.close()

    def state(self, key=None):
        with self.lock:
            payload = {"token": self.token, "settings": self.config, "modes": MODES, "events": [],
                       "kernel_helper_configured": self.kernel_helper is not None,
                       "active": self.active[0] if self.active else None,
                       "jobs": list(reversed(sorted((dict(job) for _, job in self.jobs.values()), key=lambda j: j["created"])))}
            checks = {}
            for candidate in payload["jobs"]:
                mode = candidate["mode"]
                if mode in checks or not mode.endswith("preflight") or candidate["settings"] != self.config:
                    continue
                directory, _ = self.folder(candidate["id"])
                path = directory / "output" / ("readiness.json" if mode.startswith("network") else "manifest.json")
                data = read_available(path)
                checks[mode] = readiness_view(data, candidate["state"])
            payload["readiness"] = checks
            if key is None:
                return payload
            directory, job = self.folder(key)
            events = directory / "output/observer.json"
            files = sorted(path.relative_to(directory).as_posix() for path in directory.rglob("*")
                           if path.suffix in ARTIFACTS and path.is_file() and path.resolve().is_relative_to(directory))
            payload.update(selected=job, artifacts=files, events=read_available(events) or [])
            manifest_path = "output/analysis/manifest.json" if job["mode"].startswith("network-") else "output/manifest.json"
            if manifest_path in files and (manifest := read_available(directory / manifest_path)):
                payload["findings_manifest"] = {key: manifest.get(key) for key in
                                                ("id", "started_at", "ended_at", "environment", "status", "stages", "configuration")}
                payload["findings_manifest"]["path"] = manifest_path
            if job["mode"] in {"network-localhost", "network-live", "network-archive"}:
                payload["network_console"] = tail(directory / "runner.log", 4096).decode("utf-8", errors="replace")
            if job["mode"].startswith("kernel"):
                kernel = {}
                for name in ("manifest.json", "lifecycle/status.json", "lifecycle/preflight.json", "tracee/preflight.json",
                             "tracee/out-of-box/trial.json", "tracee/tuned/trial.json"):
                    if f"output/{name}" in files:
                        record = read_available(directory / "output" / name)
                        if record is not None:
                            kernel[name] = record
                payload["kernel"] = kernel
                if job["mode"] in {"kernel-observe", "kernel-baseline"}:
                    lines = tail(directory / "runner.log", 32 * 1024).split(b"\n")[:-1]
                    marker = TRACEE_PROGRESS.encode("ascii")
                    markers = (marker, BASELINE_PROGRESS.encode("ascii"))
                    payload["kernel_console"] = b"\n".join(line for line in lines if not line.startswith(markers))[-4096:].decode("utf-8", errors="replace")
                    if job["mode"] == "kernel-baseline":
                        payload["tracee_progress"] = read_available(directory / "live-tracee.json")
                        bcc = read_available(directory / "live-bcc.json")
                        if bcc is not None and "lifecycle/status.json" not in kernel:
                            kernel["lifecycle/status.json"] = bcc
                        payload["baseline_tools"] = {}
                        for tool in BASELINE_TOOLS:
                            location = f"output/baseline-tools/{tool}/status.json"
                            snapshot = read_available(directory / f"live-{tool}.json") or {}
                            if location in files:
                                snapshot.update(read_available(directory / location) or {})
                                snapshot["evidence"] = [name for name in files if name.startswith(f"output/baseline-tools/{tool}/")]
                            if snapshot and snapshot.get("status") == "running" and job["state"] not in ACTIVE:
                                snapshot.update(status="interrupted" if job["state"] == "interrupted" else "inconclusive",
                                                reason="The helper stopped before final tool evidence arrived.")
                            if snapshot:
                                payload["baseline_tools"][tool] = snapshot
                    for line in reversed(lines):
                        if line.startswith(marker):
                            try:
                                payload["tracee_progress"] = json.loads(line[len(TRACEE_PROGRESS):])
                            except (ValueError, UnicodeError):
                                continue
                            break
            return payload

    def artifact(self, key, name):
        directory, _ = self.folder(key)
        if not isinstance(name, str) or any(part in name for part in ("\\", ":", "\x00")):
            raise ValueError("Invalid evidence path.")
        path = (directory / name).resolve()
        if not path.is_relative_to(directory) or path.suffix not in ARTIFACTS or not path.is_file():
            raise ValueError("Evidence is unavailable.")
        return path
