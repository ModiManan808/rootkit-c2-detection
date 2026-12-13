"""Validate a closed lifecycle journal and correlate independent observations."""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from detection.detection_result import DetectionResult, DetectionStatus, EvidenceOrigin, ObservationStatus, Tier
from detection.lifecycle import ModuleLedger, ProcessLedger

NAMES = {"process": "Rootkit process hiding", "module": "Rootkit module self-hiding"}
PROCESS_EVENTS = ("process_fork", "process_exec", "process_exit")
MODULE_EVENTS = ("module_load", "module_free")
VIEWS = {"/proc/modules", "/sys/module"}
NS_PER_MS = 1_000_000


def integer(row, key, minimum=1):
    value = row.get(key)
    if type(value) is not int or value < minimum:
        raise ValueError(f"invalid {key}")
    return value


def string(row, key):
    value = row.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"invalid {key}")
    return value


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(kind, row):
    if kind == "process":
        return kind, integer(row, "pid"), integer(row, "start_ns")
    require(kind == "module", "unrecognized target kind")
    return kind, string(row, "module"), integer(row, "load_ns")


@dataclass
class LifecycleImport:
    path: Path
    origin: EvidenceOrigin
    header: dict = field(default_factory=dict)
    terminal: dict = field(default_factory=dict)
    findings: list[DetectionResult] = field(default_factory=list)
    journal_sha256: str | None = None
    telemetry_issue: str | None = None
    corroboration_issue: str | None = None
    corroboration_path: Path | None = None
    independent_path: Path | None = None

    @property
    def telemetry_valid(self):
        return self.telemetry_issue is None

    def for_kind(self, kind):
        return [row for row in self.findings if row.technique_name == NAMES[kind]]


def object_row(value):
    require(isinstance(value, dict), "expected a JSON object")
    return value


def json_object(raw):
    def unique_fields(pairs):
        row = {}
        for key, value in pairs:
            require(key not in row, f"duplicate JSON key {key}")
            row[key] = value
        return row

    def reject_constant(value):
        raise ValueError(f"invalid JSON constant {value}")

    return object_row(json.loads(raw, object_pairs_hook=unique_fields, parse_constant=reject_constant))


def read_records(trial):
    """Keep parseable records from an incomplete journal for provisional review."""
    ready_ns = None
    records = []
    digest = hashlib.sha256()
    line_no = 0
    try:
        require(trial.path.is_file(), "journal is not a readable regular file")
        with trial.path.open("rb") as stream:
            for line_no, line in enumerate(stream, 1):
                digest.update(line)
                require(line.endswith(b"\n"), "incomplete JSONL record")
                row = json_object(line.decode("utf-8"))
                event = string(row, "event")
                require(not trial.terminal, "record after trial_end")
                if line_no == 1:
                    require(event == "trial_start", "journal must begin with trial_start")
                    string(row, "kernel")
                    integer(row, "sample_ms")
                    integer(row, "module_grace_ms")
                    trial.header = row
                elif event == "trial_end":
                    trial.terminal = row
                elif event == "trial_ready" and line_no == 2:
                    ready_ns = integer(row, "ts_ns", 0)
                else:
                    require(ready_ns is not None, "event before trial_ready")
                    require(event not in ("trial_start", "trial_ready"), "duplicate trial framing")
                    records.append((integer(row, "ts_ns", 0), line_no, row))
        trial.journal_sha256 = digest.hexdigest()
    except (OSError, ValueError) as exc:
        trial.telemetry_issue = f"Journal line {line_no}: {exc}" if line_no else str(exc)
    return ready_ns, records


def check_terminal(trial, ready_ns, records):
    end = trial.terminal
    require(bool(end), "missing trial_end")
    loss = integer(end, "perf_lost", 0)
    failures = integer(end, "bpf_failures", 0)
    if end.get("error") is not None:
        raise ValueError(f"monitor error: {end['error']}")
    require(ready_ns is not None, "missing trial_ready")
    require("error" in end and end.get("status") == "telemetry-valid" and not (loss or failures),
            f"terminal telemetry is invalid (perf_lost={loss}, bpf_failures={failures})")
    if "ts_ns" in end:
        finished = integer(end, "ts_ns", 0)
        require(finished >= ready_ns and all(ts <= finished for ts, _, _ in records),
                "record timestamp after trial_end")


def collect_candidates(trial, ready_ns, records):
    modules = ModuleLedger(trial.header.get("module_grace_ms", 0) * NS_PER_MS)
    processes = ProcessLedger()
    latest_pid = {}
    candidates = {}
    # Deliveries across perf buffers can arrive after records with later timestamps.
    # Apply lifecycle transitions first when a candidate shares their timestamp.
    order = sorted(records, key=lambda r: (r[0], r[2]["event"].endswith("_candidate"), r[1]))
    for ts, line_no, row in order:
        try:
            event = row["event"]
            if event in MODULE_EVENTS:
                name = string(row, "module")
                require(modules.latest.get(name, (-1, ""))[0] != ts, "ambiguous module transition")
                modules.observe(name, event, ts)
            elif event in PROCESS_EVENTS:
                _, pid, start = identity("process", row)
                if event == "process_fork":
                    require((pid, start) not in processes.forks and (pid, start) not in processes.retired,
                            "duplicate process generation")
                    latest_pid[pid] = start
                processes.observe(pid, start, event, ts)
            elif event == "hidden_process_candidate":
                key = identity("process", row)
                _, pid, start = key
                fork = integer(row, "fork_ns", 0)
                previous = integer(row, "previous_missing_ns", 0)
                require(processes.forks.get((pid, start)) == fork and latest_pid.get(pid) == start,
                        "process candidate has no matching live fork generation")
                require(fork <= previous and ready_ns <= previous < ts
                        and integer(row, "elapsed_ns", 0) == ts - fork, "invalid process candidate timing")
                require(key not in candidates, "duplicate process candidate")
                candidates[key] = row
            elif event in ("hidden_module_candidate", "module_first_visible"):
                key = identity("module", row)
                _, name, load = key
                require(modules.latest.get(name) == (load, "module_load"),
                        "module observation has no matching live load generation")
                elapsed = integer(row, "elapsed_ns", 0)
                require(ts >= ready_ns and elapsed == ts - load, "invalid module observation timing")
                if event == "hidden_module_candidate":
                    views = row.get("missing_from")
                    require(isinstance(views, list) and views and all(isinstance(v, str) and v in VIEWS for v in views)
                            and len(views) == len(set(views)), "invalid missing module inventories")
                    require(elapsed >= modules.grace_ns, "module candidate precedes its grace interval")
                    require(key not in candidates, "duplicate module candidate")
                    candidates[key] = row
            elif event == "module_visibility_settled":
                name = string(row, "module")
                phase = string(row, "phase")
                transition = integer(row, "transition_ns", 0)
                first = integer(row, "first_sample_ns", 0)
                require(phase in MODULE_EVENTS and modules.latest.get(name) == (transition, phase)
                        and transition <= first and ready_ns <= first < ts
                        and integer(row, "elapsed_ns", 0) == ts - transition, "invalid module visibility timing")
            else:
                raise ValueError(f"unsupported event {event}")
        except ValueError as exc:
            if trial.telemetry_issue is None:
                trial.telemetry_issue = f"Journal line {line_no}: {exc}"
    return candidates


def load_corroboration(trial, path, candidates):
    """Check the links to a reviewer-supplied independent observation."""
    trial.corroboration_path = path
    try:
        require(path.is_file(), "corroboration is not a readable regular file")
        bundle = json_object(path.read_text(encoding="utf-8"))
        require(string(bundle, "journal_sha256") == trial.journal_sha256,
                "corroboration references a different journal")
        base = path.resolve().parent
        relative = Path(string(bundle, "evidence_path"))
        evidence = (base / relative).resolve()
        require(not relative.is_absolute() and evidence.is_relative_to(base) and evidence.is_file(),
                "independent evidence must be a file relative to the corroboration record")
        require(not evidence.samefile(trial.path) and not evidence.samefile(path),
                "independent evidence must be separate from the lifecycle journal and review record")
        require(evidence.stat().st_size > 0, "independent evidence file is empty")
        digest = hashlib.sha256()
        with evidence.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
        require(digest.hexdigest() == string(bundle, "evidence_sha256")
                and digest.hexdigest() != trial.journal_sha256, "independent evidence digest mismatch or duplicated journal")
        rows = bundle.get("observations")
        require(isinstance(rows, list) and rows, "missing corroboration observations")
        matches = {}
        for row in rows:
            object_row(row)
            key = identity(string(row, "kind"), row)
            first = integer(row, "from_ns", 0)
            last = integer(row, "through_ns", 0)
            require(first <= last, "invalid corroboration time window")
            require(row.get("independently_alive") is True and row.get("absent_from_inventory") is True,
                    "corroboration must attest independent liveness and absence")
            views = row.get("missing_from")
            allowed = {"/proc"} if key[0] == "process" else VIEWS
            require(isinstance(views, list) and views and all(isinstance(v, str) and v in allowed for v in views),
                    "invalid corroboration inventory")
            note = string(row, "note")
            if key in candidates and first <= candidates[key]["ts_ns"] <= last:
                candidate_views = candidates[key].get("missing_from", ["/proc"])
                if not set(views).intersection(candidate_views):
                    continue
                require(key not in matches, "duplicate matching corroboration")
                matches[key] = note
        require(bool(matches), "no corroboration matched a candidate identity and observation time")
        trial.independent_path = evidence
        return matches
    except (OSError, RuntimeError, ValueError) as exc:
        trial.corroboration_issue = str(exc)
        return {}


def import_journal(path: Path, origin: EvidenceOrigin = EvidenceOrigin.EXTERNAL,
                   corroboration: Path | None = None) -> LifecycleImport:
    trial = LifecycleImport(path, origin)
    ready_ns, records = read_records(trial)
    if trial.telemetry_valid:
        try:
            check_terminal(trial, ready_ns, records)
        except ValueError as exc:
            trial.telemetry_issue = str(exc)
    candidates = collect_candidates(trial, ready_ns, records)
    confirmed = {}
    if corroboration is not None:
        if trial.telemetry_valid:
            confirmed = load_corroboration(trial, corroboration, candidates)
        else:
            trial.corroboration_path = corroboration
            trial.corroboration_issue = "Invalid journal telemetry prevents confirmation."
    for key, candidate in candidates.items():
        verified = key in confirmed
        trial.findings.append(DetectionResult(
            "T1014", NAMES[key[0]], "ebpf_lifecycle", Tier.CORRELATION,
            DetectionStatus.DETECTED if verified else DetectionStatus.INCONCLUSIVE,
            raw_output=candidate, evidence_path=path.as_posix(),
            notes=confirmed.get(key, "Suspicious cross-view candidate without accepted independent corroboration."),
            evidence_origin=origin, observation=ObservationStatus.CONFIRMED if verified else ObservationStatus.CANDIDATE,
        ))
    return trial
