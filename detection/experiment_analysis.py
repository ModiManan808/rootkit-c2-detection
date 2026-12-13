"""Analyze saved defensive evidence using the existing lab adapters."""

import csv

from detection.adapters import auditd_adapter, chkrootkit_adapter, rkhunter_adapter
from detection.beacon_detector import run as detect

TOOLS = {"auditd": auditd_adapter, "chkrootkit": chkrootkit_adapter, "rkhunter": rkhunter_adapter}


def baseline_observations(inputs):
    output = {}
    for name, tool in TOOLS.items():
        if name not in inputs:
            output[name] = {"status": "NOT RUN", "reason": "No separate saved tool log was supplied."}
            continue
        try:
            findings = tool.run(inputs[name])
            indicators = sum(row.status.value == "detected" for row in findings)
            output[name] = {"status": "INCONCLUSIVE", "indicators": indicators,
                            "reason": "Saved tool indicators have no independent same-trial specimen attribution."}
        except (OSError, ValueError) as exc:
            output[name] = {"status": "INCONCLUSIVE", "reason": str(exc)}
    return output


def network_observations(inputs, cutoff, label):
    views = {}
    for key in ("csv", "pcap"):
        if key in inputs:
            try:
                views[key] = [row.to_dict() for row in detect(inputs[key], cutoff=cutoff)]
            except (OSError, ValueError, csv.Error) as exc:
                return {"status": "INCONCLUSIVE", "reason": str(exc), "views": views, "label": label}
    if not views:
        return {"status": "NOT RUN", "reason": "No network evidence supplied.", "views": views, "label": label}
    counts = [{row["raw_output"]["source"]: row["raw_output"]["check_ins"] for row in rows}
              for rows in views.values()]
    if not all(counts) or len(counts) == 2 and counts[0] != counts[1]:
        return {"status": "INCONCLUSIVE", "reason": "Empty evidence or CSV and PCAP counts differ by source.",
                "views": views, "label": label}
    statuses = {row["status"] for rows in views.values() for row in rows}
    status = next(iter(statuses)).upper() if len(statuses) == 1 else "PARTIAL"
    control = None
    if label == "benign":
        control = {"MISSED": "expected negative", "DETECTED": "false positive",
                   "PARTIAL": "mixed timing verdicts"}[status]
    return {"status": status, "views": views, "label": label, "control": control}


def calibration_notes(config):
    notes = []
    for section in ("beacon", "module"):
        entry = config.get(section)
        if not isinstance(entry, dict):
            notes.append(f"{section.title()} calibration — built-in fallback if used.")
            continue
        held_out = entry.get("held_out")
        evidence = "held-out evaluation recorded" if isinstance(held_out, dict) else "no held-out evaluation recorded"
        state = "provisional" if entry.get("provisional") else "configured fit"
        setting = "relative_stdev_cutoff" if section == "beacon" else "grace_ms"
        notes.append(f"{section.title()} calibration — {state}; {evidence}. "
                     f"{setting}={entry.get(setting)}. Provenance: {entry.get('provenance') or 'unrecorded'}.")
        if entry.get("method"):
            notes.append(f"{section.title()} calibration method — {entry['method']}.")
        if isinstance(held_out, dict):
            counts = ", ".join(f"{key.upper()}={held_out.get(key)}" for key in ("tp", "fp", "tn", "fn"))
            scores = ", ".join(f"{key}={held_out.get(key)}" for key in ("precision", "recall", "fpr"))
            notes.append(f"Held-out beacon evaluation — {counts}; {scores}.")
    return notes
