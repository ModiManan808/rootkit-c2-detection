"""Fit a module grace period from complete benign cross-view trials."""

import argparse
import json
import sys
from pathlib import Path
from statistics import mean, median

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.calibration import DEFAULT_CONFIG, save_section

NS_PER_MS = 1_000_000


def read_cycles(path: Path) -> tuple[int, list[dict]]:
    relevant = {"trial_start", "trial_ready", "trial_end", "module_load", "module_free", "module_visibility_settled"}
    rows = []
    with path.open(encoding="utf-8") as journal:
        for number, line in enumerate(journal, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict) or not isinstance(row.get("event"), str):
                    raise ValueError
            except ValueError as exc:
                raise ValueError(f"{path}:{number}: expected a cross-view JSONL journal with stable visibility timing") from exc
            if row["event"] in relevant:
                rows.append(row)
    start = [row for row in rows if row["event"] == "trial_start"]
    ready = [row for row in rows if row["event"] == "trial_ready"]
    end = [row for row in rows if row["event"] == "trial_end"]
    if len(start) != 1 or len(ready) != 1 or len(end) != 1 or rows[0] != start[0] or rows[-1] != end[0]:
        raise ValueError(f"{path}: need one complete cross-view trial")
    if end[0].get("status") != "telemetry-valid" or any(
        end[0].get(key) != 0 for key in ("perf_lost", "bpf_failures")
    ) or end[0].get("error") is not None:
        raise ValueError(f"{path}: incomplete or invalid telemetry")

    module = start[0].get("measure_module")
    cadence = start[0].get("sample_ms")
    kernel = start[0].get("kernel")
    ready_ns = ready[0].get("ts_ns")
    if (not isinstance(module, str) or not module or not isinstance(kernel, str) or not kernel
            or type(cadence) is not int or cadence <= 0 or type(ready_ns) is not int):
        raise ValueError(f"{path}: requires monitor output from --measure-module with a valid sample cadence")
    target = [row for row in rows if row.get("module") == module]
    if any(type(row.get("ts_ns")) is not int for row in target):
        raise ValueError(f"{path}: missing monotonic timestamp for {module}")
    events = sorted(
        (row for row in target if row["event"] in {"module_load", "module_free"} and row["ts_ns"] >= ready_ns),
        key=lambda row: row["ts_ns"],
    )
    measurements = {}
    for row in target:
        if row["event"] != "module_visibility_settled":
            continue
        phase, transition, first = (row.get(key) for key in ("phase", "transition_ns", "first_sample_ns"))
        if type(transition) is not int or type(first) is not int or not isinstance(phase, str):
            raise ValueError(f"{path}: invalid stable visibility measurement for {module}")
        if transition < ready_ns:
            continue
        key = (phase, transition)
        if key in measurements or not transition <= first < row["ts_ns"]:
            raise ValueError(f"{path}: invalid or duplicate stable visibility measurement for {module}")
        measurements[key] = row["ts_ns"]

    if not events or len(events) % 2:
        raise ValueError(f"{path}: no complete set of benign load/free cycles for {module}")
    cycles = []
    for index in range(0, len(events), 2):
        load, free = events[index:index + 2]
        loaded, freed = load["ts_ns"], free["ts_ns"]
        visible = measurements.get(("module_load", loaded))
        absent = measurements.get(("module_free", freed))
        next_load = events[index + 2]["ts_ns"] if index + 2 < len(events) else None
        if (load["event"], free["event"]) != ("module_load", "module_free") or (
            visible is None or absent is None or not loaded < visible < freed < absent
            or (next_load is not None and absent >= next_load)
        ):
            raise ValueError(f"{path}: cycle for {module} lacks stable visibility/absence before the next transition")
        cycles.append({
            "journal": path.as_posix(), "module": module, "kernel": kernel,
            "load_ns": loaded, "free_ns": freed, "load_delay_ns": visible - loaded,
            "unload_delay_ns": absent - freed,
        })
    return cadence, cycles


def p99(values: list[int]) -> int:
    return sorted(values)[(99 * len(values) + 99) // 100 - 1]


def distribution(values: list[int]) -> dict:
    return {
        "mean_ms": mean(values) / NS_PER_MS, "median_ms": median(values) / NS_PER_MS,
        "p99_ms": p99(values) / NS_PER_MS, "max_ms": max(values) / NS_PER_MS,
    }


def calibrate(journals: list[Path], provenance: str, provisional: bool) -> dict:
    cadences = set()
    seen = set()
    cycles = []
    for path in sorted(journals):
        cadence, observed = read_cycles(path)
        cadences.add(cadence)
        for cycle in observed:
            identity = (cycle["kernel"], cycle["module"], cycle["load_ns"], cycle["free_ns"])
            if identity in seen:
                raise ValueError(f"{path}: duplicate module cycle")
            seen.add(identity)
        cycles.extend(observed)
    if len(cadences) != 1:
        raise ValueError("provide journals with the same sampling cadence")
    load = [cycle["load_delay_ns"] for cycle in cycles]
    unload = [cycle["unload_delay_ns"] for cycle in cycles]
    longest = [max(a, b) for a, b in zip(load, unload, strict=True)]
    return {
        "grace_ms": (p99(longest) + NS_PER_MS - 1) // NS_PER_MS,
        "sample_ms": cadences.pop(),
        "method": "nearest-rank p99 of per-cycle maximum of load and unload settling delays",
        "provenance": provenance,
        "provisional": provisional or len(cycles) < 100,
        "sample_size": len(cycles),
        "load": distribution(load),
        "unload": distribution(unload),
        "cycle_maximum": distribution(longest),
        "cycles": cycles,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journals", nargs="+", type=Path)
    parser.add_argument("--provenance", required=True, help="describe the Ubuntu VM and benign activities")
    parser.add_argument("--provisional", action="store_true")
    parser.add_argument("--output", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args()
    try:
        result = calibrate(args.journals, args.provenance, args.provisional)
        save_section(args.output, "module", result)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Module calibration failed: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
