"""Read completed Tracee 0.24.1 lab exports without invoking Tracee."""

import json
from pathlib import Path

MODES = ("out-of-box", "tuned")


def read_trial(path: Path, mode: str) -> tuple[dict, dict[str, tuple[str, str]], Path]:
    info = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(info, dict) or info.get("mode") != mode or info.get("version") != "0.24.1":
        raise ValueError(f"{path} must describe Tracee 0.24.1 in {mode} mode")
    for key in ("kernel", "specimen", "selection", "events_file"):
        if not isinstance(info.get(key), str) or not info[key].strip():
            raise ValueError(f"{path}: missing {key}")
    for key in ("btf", "kallsyms", "complete"):
        if type(info.get(key)) is not bool:
            raise ValueError(f"{path}: {key} must be a boolean")
    lost = info.get("lost_events")
    if lost is not None and (type(lost) is not int or lost < 0):
        raise ValueError(f"{path}: lost_events must be a nonnegative integer or null")
    name = info["events_file"]
    if name in {".", ".."} or "/" in name or "\\" in name or ":" in name:
        raise ValueError(f"{path}: events_file must be a filename beside the manifest")
    events_path = path.with_name(name)

    hits = {"process": [], "module": []}
    unattributed = {"process": 0, "module": 0}
    with events_path.open(encoding="utf-8") as events:
        for number, line in enumerate(events, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict) or not isinstance(row.get("eventName"), str):
                raise ValueError(f"{events_path}:{number}: expected a Tracee eventName")
            event = row["eventName"]
            arguments = row.get("args") or []
            if not isinstance(arguments, list):
                raise ValueError(f"{events_path}:{number}: expected a Tracee args array")
            args = {
                item["name"]: item.get("value")
                for item in arguments if isinstance(item, dict) and isinstance(item.get("name"), str)
            }
            if event == "hidden_kernel_module":
                if args.get("name") == "hide_module":
                    hits["module"].append(number)
                else:
                    unattributed["module"] += 1
            if event in {"hooked_syscall", "syscall_hooking"}:
                syscall = str(args.get("syscall", ""))
                if syscall in {"getdents64", "__x64_sys_getdents64"} and args.get("owner") == "hide_process":
                    hits["process"].append(number)
                else:
                    unattributed["process"] += 1

    results = {}
    for technique, positive in (("module", "DETECTED"), ("process", "PARTIAL")):
        if not (info["complete"] and info["btf"] and info["kallsyms"] and lost == 0):
            verdict = "INCONCLUSIVE"
            note = "The observation window, prerequisites, or loss accounting was incomplete."
        elif hits[technique]:
            verdict = positive
            note = f"Specimen-attributed event at line {hits[technique][0]} of the JSONL."
            if technique == "process":
                note += " The syscall-hook event does not identify the hidden PID."
        else:
            verdict = "MISSED"
            note = "No specimen-attributed event in this completed observation window."
        if unattributed[technique]:
            note += f" Unattributed events of interest: {unattributed[technique]}."
        results[technique] = (verdict, note)
    return info, results, events_path


def comparison_rows(out_of_box: Path | None, tuned: Path | None) -> dict[str, list[tuple[str, str, str]]]:
    rows = {"process": [], "module": []}
    identity = None
    for mode, path in zip(MODES, (out_of_box, tuned), strict=True):
        if path is None:
            for entries in rows.values():
                entries.append((mode, "NOT RUN", "Tracee 0.24.1 Ubuntu trial pending. Kernel, BTF and kallsyms unrecorded."))
            continue
        info, results, events = read_trial(path, mode)
        run_identity = (info["kernel"], info["specimen"])
        if identity is not None and identity != run_identity:
            raise ValueError("Tracee mode comparison requires the same kernel and specimen")
        identity = run_identity
        context = (
            f"Tracee {info['version']} · kernel {info['kernel']} · BTF {info['btf']} · kallsyms {info['kallsyms']} · "
            f"lost events {info.get('lost_events')} · selection {info['selection']}. "
            f"Specimen {info['specimen']}. Manifest {path.as_posix()}. Events {events.as_posix()}."
        )
        for technique, (status, evidence) in results.items():
            rows[technique].append((mode, status, f"{evidence} {context}"))
    return rows
