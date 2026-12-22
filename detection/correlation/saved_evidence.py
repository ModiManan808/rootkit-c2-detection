"""Correlate the lab's archived evidence without running host tooling."""

import re
from pathlib import Path

from detection.beacon_detector import run
from detection.detection_result import DetectionStatus, GapAnalysisEntry

TOOLS = ("auditd", "chkrootkit", "rkhunter")


def kernel_walkthrough(transcript_path: Path, findings):
    """Present the recorded inventory views without inferring unrecorded stages."""
    lines = re.sub(r"\x1b\[[0-9;]*m|\x00", "", transcript_path.read_text(encoding="utf-8")).splitlines()
    stages = {
        label: [line for line in lines if any(term in line for term in terms)]
        for label, terms in {
            "Before": ("is visible via ps", "Found a stale hide_module ("),
            "During": ("Process hidden from ps.", "hide_module ABSENT.", "despite lsmod"),
            "After": ("Modules unloaded, target process",),
        }.items()
    }
    walkthroughs = {}
    for kind, finding, before, conventional in zip(
        ("process", "module"), findings, ("visible via ps", "stale hide_module"), ("ps -p", "lsmod"), strict=True,
    ):
        notes = finding["notes"].splitlines()
        walkthroughs[kind] = {
            "before": [line for line in stages["Before"] if before in line],
            "conventional": [line for line in notes if line.startswith(conventional)],
            "independent": [line for line in notes if line.startswith(("[eBPF cross-view]", "/proc/"))],
            "after": stages["After"],
            "tools": [line for line in notes if line.startswith(("auditd (", "chkrootkit (", "rkhunter (", "Related chkrootkit"))],
            "finding": finding,
        }
    return stages, walkthroughs


def rootkit_findings(transcript_path: Path, ground_truth_path: Path) -> list[GapAnalysisEntry]:
    transcript = re.sub(r"\x1b\[[0-9;]*m", "", transcript_path.read_text(encoding="utf-8")).replace("\x00", "")
    ground_truth = ground_truth_path.read_text(encoding="utf-8")
    _, marker, verification = transcript.partition("DETECTION VERIFICATION (per-event")
    events, table_marker, table = verification.partition("Flagged text / notes (raw tool output, unfiltered)")
    table, verdict_marker, _ = table.partition("VERDICT (computed from this run")
    if not all((marker, table_marker, verdict_marker)):
        raise ValueError("Module 1 transcript lacks a complete per-event baseline and tool output")
    module_loads = set(re.findall(r"^\[GROUND TRUTH\] module load: [^\n]+", ground_truth, re.M))
    rkhunter_version = re.search(r"\[ Rootkit Hunter version ([^\]\n]+) \]", transcript)

    findings = []
    for is_process, module, name in (
        (True, "hide_process", "Rootkit process hiding"),
        (False, "hide_module", "Rootkit module self-hiding"),
    ):
        load = re.search(rf"{module}\.ko load \(pid=(\d+)\): ground truth = CONFIRMED\n", events)
        if not load:
            raise ValueError(f"Module 1 transcript lacks a confirmed load for {module}")
        load_pid = load[1]
        observed = re.search(rf"^\[GROUND TRUTH\] module load: pid={load_pid} comm=insmod ts=\d+$", transcript, re.M)
        if not observed or observed[0] not in module_loads:
            raise ValueError(f"eBPF log lacks the same-run module load for {module}")

        load_row = re.match(r"(?:[ \t]+(?:auditd|chkrootkit|rkhunter):[^\n]+\n){3}", events[load.end():])
        if not load_row:
            raise ValueError(f"Module 1 transcript lacks tool results for {module}")
        baseline = load_row[0]
        notes = [observed[0]]
        if is_process:
            event = re.search(
                r"Process hiding event[^\n]*\n[^\n]*\(pid=(\d+)\): confirmed alive[^\n]*\n"
                r"((?:[ \t]+(?:auditd|chkrootkit|rkhunter):[^\n]+\n){3})", events,
            )
            if not event:
                raise ValueError("Module 1 transcript lacks the process hiding event and baseline")
            pid, baseline = event.groups()
            fork = re.search(rf"^\[GROUND TRUTH\] fork: pid={pid} [^\n]+", ground_truth, re.M)
            hidden = re.search(rf"^.*ps -p {pid} .*Process hidden from ps\.$", transcript, re.M)
            alive = re.search(rf"^.* /proc/{pid}/status .*process is REALLY running\.$", transcript, re.M)
            if not all((fork, hidden, alive)):
                raise ValueError("Module 1 lacks corroboration for the hidden process")
            notes.extend(match[0].removeprefix("[OK] ") for match in (fork, hidden, alive))
        else:
            hidden = re.search(r"^.*lsmod .*hide_module ABSENT\.[^\n]*$", transcript, re.M)
            alive = re.search(r"^.* /proc/hide_ctl exists .*module really is loaded[^\n]*$", transcript, re.M)
            if not all((hidden, alive)):
                raise ValueError("Module 1 lacks corroboration for the hidden module")
            notes.extend(match[0].removeprefix("[OK] ") for match in (hidden, alive))

        tool_results = dict(re.findall(r"^[ \t]+(\w+):[ \t]+([^\n]+)$", baseline, re.M))
        if set(tool_results) != set(TOOLS) or any(
            not value.startswith(("MISSED", "DETECTED", "does not mention", "mentions this PID"))
            for value in tool_results.values()
        ):
            raise ValueError(f"Module 1 baseline has missing or unrecognized tool results for {module}")
        notes.extend(
            f"{tool} ({'hidden PID' if is_process else 'module load PID'}): {tool_results[tool]}"
            for tool in TOOLS
        )
        related = [tool for tool in TOOLS if tool_results[tool].startswith(("DETECTED", "mentions this PID"))]
        chkproc = re.search(r"^chkrootkit\s+partial\s+([^\n]*hidden processes with chkproc[^\n]*)", table, re.M)
        if is_process and chkproc and "chkrootkit" not in related:
            related.append("chkrootkit")
        if is_process and chkproc:
            notes.append(f"Related chkrootkit warning without PID attribution: {chkproc[1].strip()}")
        notes.append(
            f"Archived tool context: rkhunter {rkhunter_version[1] if rkhunter_version else 'version unrecorded'}. "
            "Exact kernel release and auditd, chkrootkit and BCC versions are unrecorded in these findings."
        )
        notes.append("Whole-system scanner warnings alone do not identify the hidden object.")
        findings.append(GapAnalysisEntry(
            technique_id="T1014",
            technique_name=name,
            ground_truth_confirmed=True,
            detected_by=[],
            missed_by=[tool for tool in TOOLS if tool not in related],
            overall_status=DetectionStatus.PARTIAL if related else DetectionStatus.MISSED,
            evidence_paths=[transcript_path.as_posix(), ground_truth_path.as_posix()],
            notes="\n".join(notes).replace("[GROUND TRUTH]", "[eBPF cross-view]"),
        ))
    return findings


def beacon_finding(ground_path: Path, capture_path: Path | None = None, *, cutoff=None) -> GapAnalysisEntry:
    ground = run(ground_path, cutoff=cutoff)
    detected = run(capture_path, cutoff=cutoff) if capture_path else ground
    if not ground:
        raise ValueError(f"no beacon observations in {ground_path}")
    expected = {row.raw_output["source"]: row.raw_output["check_ins"] for row in ground}
    actual = {row.raw_output["source"]: row.raw_output["check_ins"] for row in detected}
    if expected != actual:
        raise ValueError("beacon CSV and PCAP counts differ by source; use a matched capture")

    statuses = {row.status for row in detected}
    notes = [
        "Packet timestamps were compared with the listener's accepted check-ins by source and count."
        if capture_path else "Source observations and timing verdict are derived from the same input file."
    ]
    for row in detected:
        stats = row.raw_output
        variation = stats["relative_stdev"]
        variation_text = f"{variation:.2%}" if variation is not None else "unavailable"
        notes.append(
            f"{stats['source']}: {row.status.value.upper()} across {stats['check_ins']} requests and "
            f"{stats['intervals']} gaps. Mean gap {stats['mean_seconds']:.2f} s. "
            f"Relative standard deviation {variation_text}. {row.notes}."
        )
    return GapAnalysisEntry(
        technique_id=detected[0].technique_id,
        technique_name=detected[0].technique_name,
        ground_truth_confirmed=True,
        detected_by=["beacon_detector"] if DetectionStatus.DETECTED in statuses else [],
        missed_by=["beacon_detector"] if DetectionStatus.MISSED in statuses else [],
        overall_status=next(iter(statuses)) if len(statuses) == 1 else DetectionStatus.PARTIAL,
        evidence_paths=[path.as_posix() for path in (ground_path, capture_path) if path],
        notes="\n".join(notes),
    )
