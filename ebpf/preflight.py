"""Check prerequisites for the Ubuntu lifecycle monitor."""

import os
import platform
import subprocess
from pathlib import Path

from ebpf.lifecycle_monitor import HOOKS

SYSTEM_PYTHON = "/usr/bin/python3"
TRACEFS_ROOTS = (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing"))
DIAGNOSTIC_PACKAGES = (
    "python3-bpfcc", "libbpfcc", "bpfcc-tools", "clang", "clang-[0-9]*",
    "libclang1-[0-9]*", "libclang-cpp[0-9]*", "libllvm[0-9]*",
)


def package_versions(result):
    """Record installed packages without making optional inventory a prerequisite."""
    try:
        query = subprocess.run(
            ["/usr/bin/dpkg-query", "-W", r"-f=${binary:Package}\t${db:Status-Status}\t${Version}\n",
             *DIAGNOSTIC_PACKAGES],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        result["package_query_note"] = f"Could not query installed packages: {exc}"
        return
    # dpkg-query can return partial results when a package pattern has no match.
    versions = {}
    for line in query.stdout.splitlines():
        package, _, details = line.partition("\t")
        state, _, version = details.partition("\t")
        if package and state == "installed" and version:
            versions[package] = version
    result["installed_packages"] = versions
    if query.returncode:
        result["package_query_note"] = query.stderr.strip() or f"dpkg-query exited {query.returncode}"


def check():
    system, kernel = platform.system(), platform.release()
    errors = []
    result = {"system": system, "kernel": kernel, "python": SYSTEM_PYTHON, "errors": errors,
              "collector_permissions": "unsupported", "tracepoint_status": "not checked",
              "scope": "Prerequisites only. Monitor compilation and attachment require a live trial."}
    if system != "Linux":
        errors.append("Live lifecycle monitoring requires an Ubuntu VM.")
        return result
    try:
        release = platform.freedesktop_os_release()
        result["distribution"] = release.get("PRETTY_NAME")
        result["distribution_version"] = release.get("VERSION_ID")
        if release.get("ID") != "ubuntu":
            errors.append("Live lifecycle monitoring requires Ubuntu.")
    except OSError as exc:
        errors.append(f"Cannot identify the Linux distribution: {exc}")
    elevated = os.geteuid() == 0
    result["collector_permissions"] = "elevated" if elevated else "required"
    if not elevated:
        errors.append("Live lifecycle collection requires the restricted kernel collector or an administrator-run terminal trial.")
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
    result["tracepoint_status"] = "available" if result["tracefs"] else ("unavailable" if elevated else "unverified")
    if result["tracefs"] is None:
        errors.append(f"Required tracepoints {result['tracepoint_status']} for this account: {missing}")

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
    package_versions(result)
    return result
