"""Transfer a fixed, administrator-installed benign kernel run to the dashboard."""

import argparse
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from uuid import uuid4
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
TRACE_MODES = ("none", "out-of-box", "tuned")
LIMIT = 32 * 1024 * 1024
TRACEE_PROGRESS = "LAB_TRACEE_PROGRESS "
BASELINE_PROGRESS = "LAB_BASELINE_PROGRESS "


def installed_helper(path):
    path = path.resolve(strict=True)
    if path.name != "kernel_bridge.py" or not path.is_file():
        raise ValueError("Select the installed kernel_bridge.py.")
    for component in (path, *path.parents):
        info = component.stat()
        if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError("Every component of the installed helper path must be root-owned and admin-writable only.")
    return path


def evidence_name(name):
    path = PurePosixPath(name)
    return (not path.is_absolute() and ".." not in path.parts and "\\" not in name and ":" not in name
            and (name in {"manifest.json", "kernel-runner.log"}
                 or (len(path.parts) > 1 and path.parts[0] in {"calibration", "lifecycle", "tracee", "baseline-tools"})))


def unpack(archive, destination):
    with ZipFile(archive) as bundle:
        files = bundle.infolist()
        if (not files or sum(item.file_size for item in files) > LIMIT
                or len(files) != len({item.filename for item in files})
                or any(not evidence_name(item.filename) or item.is_dir() for item in files)):
            raise ValueError("Kernel helper returned an invalid evidence bundle.")
        destination.mkdir()
        for item in files:
            target = destination / item.filename
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(item) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output)


def received(helper, mode, tracee, output):
    path = installed_helper(helper)
    command = ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", str(path), "collect", mode, tracee]
    with tempfile.TemporaryFile() as archive, subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=archive) as child:
        def stop(signum, frame):
            if child.poll() is None:
                child.terminate()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        print("Running the approved benign kernel helper.", flush=True)
        code = child.wait()
        size = archive.tell()
        if not size:
            raise ValueError(f"Kernel helper returned no evidence (exit {code}). Check the configured sudo authorization.")
        if size > LIMIT:
            raise ValueError("Kernel helper evidence exceeded its size limit.")
        archive.seek(0)
        unpack(archive, output)
    return code


def collect(mode, tracee):
    if os.geteuid() != 0:
        raise ValueError("The administrator-installed collector requires its dedicated authorization.")
    installed_helper(Path(__file__))
    os.chdir(ROOT)
    os.environ.clear()
    os.environ.update(PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", LANG="C.UTF-8")
    sys.path.insert(0, str(ROOT))
    from detection import experiment

    with tempfile.TemporaryDirectory(prefix="benign-kernel-") as folder:
        baseline = mode == "observe-baseline"
        target = Path(folder) / (uuid4().hex if baseline else "run")
        args = ["observe" if baseline else mode, str(target)]
        if tracee != "none":
            args += ["--tracee", tracee]
        # Reserve stdout for the evidence bundle and keep the actual elevated runner diagnostics with the run.
        diagnostic = Path(folder) / "kernel-runner.log"
        with os.fdopen(os.dup(1), "wb") as transport, os.fdopen(os.dup(2), "wb") as live, diagnostic.open("wb") as log:
            def progress(marker, snapshot):
                try:
                    live.write((marker + json.dumps(snapshot) + "\n").encode("ascii"))
                    live.flush()
                except BrokenPipeError:
                    pass  # The evidence bundle still needs to close if the observer disconnects.

            sys.stdout.flush()
            os.dup2(log.fileno(), 1)
            os.dup2(log.fileno(), 2)
            code = experiment.main(
                args,
                tracee_progress=(lambda snapshot: progress(TRACEE_PROGRESS, snapshot)) if args[0] == "observe" else None,
                baseline_progress=(lambda snapshot: progress(BASELINE_PROGRESS, snapshot)) if baseline else None,
            )
            sys.stdout.flush()
            with ZipFile(transport, "w") as bundle:
                bundle.write(diagnostic, "kernel-runner.log")
                for item in sorted(target.rglob("*")):
                    name = item.relative_to(target).as_posix()
                    if evidence_name(name) and item.is_file() and not item.is_symlink():
                        bundle.write(item, name)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("collect", "receive"))
    parser.add_argument("mode", choices=("preflight", "observe", "observe-baseline"))
    parser.add_argument("tracee", choices=TRACE_MODES)
    parser.add_argument("--helper", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Kernel privilege delegation is available on Linux.")
    if args.action == "collect":
        if args.helper or args.output:
            parser.error("The privileged collector takes only the fixed mode and Tracee selection.")
        return collect(args.mode, args.tracee)
    if not args.helper or not args.output:
        parser.error("The receiving runner needs a configured helper and output directory.")
    try:
        return received(args.helper, args.mode, args.tracee, args.output)
    except (OSError, ValueError, BadZipFile) as exc:
        print(f"Kernel observation could not finish: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
