"""Check prerequisites for the Ubuntu lifecycle monitor."""

import os
import platform
import subprocess
from pathlib import Path

from ebpf.lifecycle_monitor import HOOKS

SYSTEM_PYTHON = "/usr/bin/python3"
TRACEFS_ROOTS = (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing"))


def check():
    system, kernel = platform.system(), platform.release()
    errors = []
    result = {"system": system, "kernel": kernel, "python": SYSTEM_PYTHON, "errors": errors}
    if system != "Linux":
        errors.append("Live lifecycle monitoring requires an Ubuntu VM.")
        return result
    try:
        release = platform.freedesktop_os_release()
        result["distribution"] = release.get("PRETTY_NAME")
        if release.get("ID") != "ubuntu":
            errors.append("Live lifecycle monitoring requires Ubuntu.")
    except OSError as exc:
        errors.append(f"Cannot identify the Linux distribution: {exc}")
    if os.geteuid() != 0:
        errors.append("Run the live lifecycle check with sudo inside the Ubuntu VM.")
    headers = Path("/lib/modules") / kernel / "build/Makefile"
    result["kernel_headers"] = str(headers.parent)
    if not os.access(headers, os.R_OK):
        errors.append(f"Missing readable running-kernel headers: {headers}")
    for path in ("/proc", "/proc/modules", "/sys/module"):
        if not os.access(path, os.R_OK | (os.X_OK if path != "/proc/modules" else 0)):
            errors.append(f"Cannot access {path}")

    points = [
        f"{'module' if hook.startswith('module_') else 'sched'}/{hook}"
        for hook, _ in HOOKS
    ]
    result["tracepoints"] = points
    missing = {
        str(root): [point for point in points if not os.access(root / "events" / point / "id", os.R_OK)]
        for root in TRACEFS_ROOTS
    }
    result["tracefs"] = next((root for root, absent in missing.items() if not absent), None)
    if result["tracefs"] is None:
        errors.append(f"Required tracepoints unavailable: {missing}")

    command = [
        SYSTEM_PYTHON, "-I", "-c",
        "import sys; print(sys.version.split()[0]); "
        "sys.exit('Python 3.10 or newer required') if sys.version_info < (3, 10) else None; "
        "import bcc; from bcc import BPF; print(bcc.__file__)",
    ]
    try:
        probe = subprocess.run(command, capture_output=True, text=True, timeout=10, check=True)
        result["python_version"], result["bcc_module"] = probe.stdout.strip().splitlines()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "stderr", None)
        errors.append(f"Cannot verify system Python with BCC: {detail or exc}")
    return result
