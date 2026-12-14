"""Present archived detection validation or live benign localhost observation."""

import argparse
import csv
import json
import math
import runpy
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from demo import presentation
from detection import experiment
from detection.beacon_detector import MIN_INTERVALS, load_cutoff, pcap_check_ins, read_csv, run as timing_detector
from detection.calibration import DEFAULT_CONFIG, read_config
from detection.capture_provenance import CHECKSUM_OPERATION, verify_checksum_copy
from detection.correlation.network_controls import trial_result
from detection.detection_result import EvidenceOrigin
from detection.run_manifest import fingerprint, write_json

ARCHIVE = ROOT / "docs/evidence"
SAMPLES = {"beacon": "beacon_pcap", "benign": "benign_http"}
NAMES = {"suricata": "Suricata", "zeek": "Zeek", "beacon_detector": "Timing comparator"}
TIMEOUT = 60


@dataclass(frozen=True)
class Sample:
    name: str
    label: str
    origin: str
    pcap: Path
    listener: Path
    error: str | None = None
    replay_pcap: Path | None = None
    normalization: Path | None = None


def archive_paths(label):
    base = SAMPLES[label]
    return ARCHIVE / f"{base}_run.pcap", ARCHIVE / f"{base}_checkins.csv"


def preflight(tool, output, args):
    binary = shutil.which(tool)
    info = {"version": None, "binary": None, "profile_hashes": {}, "reason": None}
    if binary is None:
        info["reason"] = f"{NAMES[tool]} is unavailable on PATH."
        return info
    try:
        binary = Path(binary).resolve()
        flag = "-V" if tool == "suricata" else "--version"
        proc = subprocess.run([str(binary), flag], cwd=output, capture_output=True, timeout=10)
        version = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").strip()
        if proc.returncode or not version:
            raise ValueError(f"version check failed (exit {proc.returncode})")
        info.update(version=version, binary=str(binary))
        profiles = output / "profiles"
        profiles.mkdir(exist_ok=True)
        if tool == "suricata":
            config = Path(shutil.copyfile(args.suricata_config, profiles / "suricata.yaml"))
            rules = Path(shutil.copyfile(args.suricata_rules, profiles / "rules.rules"))
            info.update(configuration=config, rules=rules)
            info["profile_hashes"] = {"configuration_sha256": fingerprint(config), "rules_sha256": fingerprint(rules)}
        else:
            config = profiles / "zeek-profile.txt"
            binary_hash = fingerprint(binary)
            config.write_text(f"{version}\nBinary SHA-256 {binary_hash}\n"
                              "Packaged standalone scripts; zeek -r capture.pcap LogAscii::use_json=T\n",
                              encoding="utf-8")
            info["configuration"] = config
            info["profile_hashes"] = {"binary_sha256": binary_hash}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        info["reason"] = str(exc)
    return info


def reviewed_scope(tool, info, review):
    entry = review.get(tool)
    fallback = {"capability": "unknown", "signals": {}}
    if not info["reason"] and isinstance(entry, dict) and entry.get("version") == info["version"] and all(
        entry.get(key) == value for key, value in info["profile_hashes"].items()
    ):
        return {key: entry.get(key) for key in ("capability", "signals", "coverage_note")}
    reason = ("Review does not match this executable version or profile hashes." if entry
              else "No reviewed detection profile supplied. Alert coverage is unverified.")
    return dict(fallback, coverage_note=reason)


def capture_trial(output, tool, label, info, review, *, sample=None, timeout=TIMEOUT):
    if sample is None:
        sample = Sample(label, label, "archived", *archive_paths(label))
    directory = output / "tool-runs" / f"{tool}-{sample.name}"
    directory.mkdir(parents=True)
    pcap, listener = sample.pcap, sample.listener
    files = {}
    trial = dict(schema=1, tool=tool, label=sample.label, origin=sample.origin, sample=sample.name, version=info["version"],
                 collection="not-run", exit_code=None, reason=info["reason"], files=files,
                 **reviewed_scope(tool, info, review))

    def register(role, path):
        files[role] = {"file": path.name, "sha256": fingerprint(path)}

    try:
        if not pcap.is_file():
            trial["reason"] = f"Capture is missing: {pcap.name}"
        else:
            evidence = Path(shutil.copyfile(sample.replay_pcap or pcap, directory / "capture.pcap"))
            register("capture", evidence)
            if sample.replay_pcap:
                register("raw_capture", Path(shutil.copyfile(pcap, directory / "raw-capture.pcap")))
                register("normalization", Path(shutil.copyfile(sample.normalization, directory / "normalization.json")))
        if listener.is_file():
            listener_copy = Path(shutil.copyfile(listener, directory / "checkins.csv"))
            register("listener", listener_copy)
        if sample.error:
            trial.update(input_valid=False, reason=sample.error)
            return directory / "trial.json"
        if trial["reason"]:
            return directory / "trial.json"

        config = Path(shutil.copyfile(info["configuration"], directory / info["configuration"].name))
        register("configuration", config)
        if tool == "suricata":
            rules = Path(shutil.copyfile(info["rules"], directory / "rules.rules"))
            register("rules", rules)
            command = [info["binary"], "-c", config.name, "-S", rules.name, "-r", "capture.pcap",
                       "-l", str(directory), "-k", "all", "--init-errors-fatal",
                       "--set", "pcap-file.delete-when-done=false", "--set", "unix-command.enabled=no",
                       "--set", "detect.sgh-mpm-caching=no"]
            logs = {"eve": "eve.json"}
        else:
            command = [info["binary"], "-r", "capture.pcap", "LogAscii::use_json=T"]
            logs = {"conn": "conn.log", "http": "http.log", "notice": "notice.log"}
        trial.update(collection="incomplete", command=command)
        diagnostics = directory / "engine.log"
        try:
            with diagnostics.open("xb") as log:
                completed = subprocess.run(command, cwd=directory, stdin=subprocess.DEVNULL, stdout=log,
                                           stderr=subprocess.STDOUT, timeout=timeout)
                trial["exit_code"] = completed.returncode
                if completed.returncode != 0:
                    trial["reason"] = f"{NAMES[tool]} exited {completed.returncode}. See engine.log."
                elif not listener.is_file():
                    trial["reason"] = "The matched listener CSV is missing."
                else:
                    trial["collection"] = "complete"
                    notice = directory / "notice.log"
                    if tool == "zeek" and not notice.exists():
                        notice.touch(exist_ok=False)
                        log.write(b"Zeek exited successfully without producing a notice.log.\n")
        finally:
            for role, name in {**logs, "diagnostics": diagnostics.name}.items():
                file = directory / name
                if file.is_file():
                    register(role, file)
    except (OSError, subprocess.SubprocessError) as exc:
        trial.update(collection="incomplete", reason=str(exc))
    except KeyboardInterrupt:
        trial.update(collection="incomplete", reason="Offline replay interrupted.")
        raise
    finally:
        write_json(directory / "trial.json", trial)
    return directory / "trial.json"


def show_raw_logs(tool, manifest, files):
    sources = (("eve", ("flow", "http", "alert")),) if tool == "suricata" else (
        ("conn", ()), ("http", ()), ("notice", ()),
    )
    for role, events in sources:
        if role not in files:
            if files.get("diagnostics"):
                print(f"{role}: no log file was produced.")
            continue
        path = Path(files[role])
        first = {}
        with path.open(encoding="utf-8", errors="replace") as source:
            for line in source:
                if not line.strip():
                    continue
                try:
                    kind = json.loads(line).get("event_type") if events else role
                except (ValueError, AttributeError):
                    continue
                if kind in (events or (role,)):
                    first.setdefault(kind, line.strip())
                if len(first) == len(events or (role,)):
                    break
        print(f"Raw log excerpts from {manifest.parent / path.name}")
        for kind in events or (role,):
            raw = first.get(kind)
            print(f"  {kind}: " + (
                raw[:650] + (" …" if len(raw) > 650 else "") if raw else "no record in this log."
            ))


def show_trial(tool, manifest):
    result, _ = trial_result(tool, manifest, EvidenceOrigin.ARCHIVED)
    facts = result.raw_output
    print(f"Execution {facts['collection']} (exit {facts['exit_code']}); "
          f"evidence {'verified' if facts['collection_valid'] else 'unverified'}.")
    if facts["collection_valid"] and facts["expected_http"] is not None:
        print(f"HTTP visibility: {facts['visible_http']}/{facts['expected_http']} captured requests; "
              f"{facts['visible_flows']} matching flows.")
    if facts["collection_valid"]:
        print(f"Security records: {facts['raw_alerts']} logged; {len(facts['attributed'])} attributed.")
        if facts["logged_signals"]:
            print("Logged IDs: " + ", ".join(f"{key} ({count})" for key, count in sorted(facts["logged_signals"].items())))
        if facts["checksum_alerts"]:
            print(f"Suricata checksum diagnostics (SID 2200074): {facts['checksum_alerts']}.")
        if facts["attributed"]:
            record = facts["attributed"][0]
            print(f"First attributed signal: {record['id']} ({record['class']}), {record['line']}.")
    print(f"Detection verdict: {status_label(result.status.value)}. {result.notes}")
    if facts["control"]:
        print(f"Benign control: {facts['control']}.")
    show_raw_logs(tool, manifest, facts.get("files", {}))
    if diagnostics := facts.get("files", {}).get("diagnostics"):
        print(f"Engine diagnostics: {diagnostics}")
    print(f"Trial record: {manifest}")


def status_label(status):
    return "NOT APPLICABLE" if status == "n/a" else status.upper()


def show_timing(sample, cutoff):
    if sample.error:
        presentation.result(sample.error, "INCONCLUSIVE")
        return
    try:
        rows = timing_detector(sample.pcap, cutoff=cutoff)
    except (OSError, ValueError) as exc:
        presentation.result(str(exc), "INCONCLUSIVE")
        return
    if not rows or any(row.raw_output["intervals"] < MIN_INTERVALS or row.raw_output["relative_stdev"] is None
                       for row in rows):
        presentation.result(f"Insufficient timing evidence in {sample.name}.", "INCONCLUSIVE")
        return
    presentation.timing_results(rows, cutoff, f"{sample.origin.title()} {sample.name.replace('-', ' ')} PCAP")
    if sample.label == "benign":
        statuses = {row.status.value for row in rows}
        outcome = {"detected": "false positive", "missed": "expected negative"}
        print("Timing control: " + (outcome[next(iter(statuses))] if len(statuses) == 1 else "mixed verdicts") + ".")


def show_matrix(rows):
    values = []
    for row in rows:
        facts = row["raw_output"]
        expected = facts.get("expected_http")
        visible = f"{facts.get('visible_http', 0)}/{expected}" if expected is not None and facts.get("collection_valid", True) else "—"
        alerts = f"{len(facts['attributed'])}/{facts['raw_alerts']}" if "attributed" in facts and facts["collection_valid"] else "—"
        name = facts.get("sample") or facts["label"]
        sample = f"{row.get('evidence_origin', 'unknown')} {name.replace('-', ' ')}"
        if name != facts["label"]:
            sample += f" ({facts['label']})"
        execution = facts.get("collection", "timing" if row["source"] == "beacon_detector" else "not-run")
        if facts.get("exit_code") is not None:
            execution += f" (exit {facts['exit_code']})"
        evidence = ("verified" if facts["collection_valid"] else "unverified") if "collection_valid" in facts else "—"
        replay = "derived" if facts.get("raw_capture_sha256") else ("raw" if facts.get("capture_sha256") else "—")
        values.append((NAMES[row["source"]], sample, execution, evidence, replay, visible, alerts,
                       status_label(row["status"]), facts.get("control") or "—"))
    headings = ("Control", "Sample", "Run", "Evidence", "PCAP", "HTTP seen", "Security records attributed/total", "Detection verdict", "Benign outcome")
    widths = [max(map(len, column)) for column in zip(headings, *values)]
    for row in (headings, tuple("-" * width for width in widths), *values):
        print(" | ".join(value.ljust(width) for value, width in zip(row, widths)))


def normalize_capture(raw, binary):
    derived = raw.with_name("checksum-corrected.pcap")
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, check=True, timeout=10)
    version_text = (version.stdout + version.stderr).strip()
    if not version_text:
        raise ValueError("tcprewrite version output is empty.")
    raw_hash = fingerprint(raw)
    command = [binary, "--fixcsum", f"--infile={raw.name}", f"--outfile={derived.name}"]
    with raw.with_name("tcprewrite.log").open("xb") as log:
        subprocess.run(command, cwd=raw.parent, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=60)
    if fingerprint(raw) != raw_hash:
        raise ValueError("Raw capture changed during checksum normalization.")
    verify_checksum_copy(raw, derived)
    record = raw.with_name("normalization.json")
    write_json(record, dict(operation=CHECKSUM_OPERATION, version=version_text, command=command,
                            raw_sha256=raw_hash, derived_sha256=fingerprint(derived)))
    return derived, record


def collect_live(output, name, *, health_checks, checksum_tool=None):
    from scapy.error import Scapy_Exception

    directory = output / "captures" / name
    raw = directory / "traffic.pcap"
    reason = None
    derived = record = None
    try:
        capture_file = ROOT / "module2-c2-beacon/capture_run.py"
        capture = runpy.run_path(str(capture_file))["capture"]
        capture(directory, duration=0, benign=True, health_checks=health_checks, show_requests=True)
        if checksum_tool:
            derived, record = normalize_capture(raw, checksum_tool)
    except (OSError, RuntimeError, ValueError, Scapy_Exception, subprocess.SubprocessError) as exc:
        reason = f"{name} collection failed: {exc}"
        presentation.result(reason, "INCONCLUSIVE")
    return Sample(name, "benign", "live", raw, directory / "checkins.csv", reason, derived, record)


def show_evidence(sample):
    try:
        accepted = sum(map(len, read_csv(sample.listener).values()))
        captured = sum(1 for _ in pcap_check_ins(sample.pcap))
        presentation.result(f"{sample.name.replace('-', ' ').capitalize()}: listener {accepted}, packet capture {captured}.",
                            "INCONCLUSIVE" if accepted != captured or not captured else None)
        print(f"  CSV {sample.listener}\n  PCAP {sample.pcap}")
        if sample.normalization:
            provenance = json.loads(sample.normalization.read_text(encoding="utf-8"))
            print(f"  Diagnostic replay copy {sample.replay_pcap}\n  Provenance {sample.normalization}"
                  f"\n  Raw SHA-256 {provenance['raw_sha256']}\n  Replay SHA-256 {provenance['derived_sha256']}")
    except (OSError, ValueError, csv.Error) as exc:
        presentation.result(f"{sample.name}: {exc}", "INCONCLUSIVE")


def run(args):
    output = args.output.resolve()
    if any(output.is_relative_to(path) for path in (ARCHIVE, ROOT / "docs/reports", ROOT / "ebpf/ground_truth_logs")):
        raise ValueError("Choose an output outside the curated evidence and reports.")
    review = read_config(args.review) if args.review else {}
    if args.review and not args.review.is_file():
        raise ValueError(f"Review file is unavailable: {args.review}")
    capture_options = {}
    if args.normalize_checksums:
        checksum_tool = shutil.which("tcprewrite")
        if not checksum_tool:
            raise ValueError("tcprewrite is unavailable on PATH. Install tcpreplay or choose unmodified raw replay.")
        capture_options["checksum_tool"] = str(Path(checksum_tool).resolve())
    output.mkdir(parents=True)
    calibration = output / "calibration.json"
    write_json(calibration, read_config(DEFAULT_CONFIG))
    tools = {tool: preflight(tool, output, args) for tool in ("suricata", "zeek")}
    for tool, info in tools.items():
        message = info["reason"] or info["version"]
        presentation.result(f"{NAMES[tool]} preflight — {message}", "NOT RUN" if info["reason"] else None)
        if not info["reason"]:
            print("  " + ", ".join(f"{key}={value}" for key, value in info["profile_hashes"].items()))

    def stage(number, title, explanation):
        if number > 1 and not args.no_pause:
            presentation.pause(f"continue to step {number}")
        presentation.phase(f"STEP {number} of 10 — {title}", explanation)

    live = args.mode == "live"
    stage(1, "The research question",
          "A C2 beacon checks in with a command server for instructions. This demonstration evaluates existing controls.")
    if live:
        stage(2, "The live benign workloads",
              "Both workloads are harmless localhost HTTP. Periodic health checks can resemble beacon timing. "
              "Archived positive beacon evidence stays separate.")
    else:
        stage(2, "The saved laboratory evidence",
              "The labelled beacon and irregular benign recordings give each tool the same saved input.")
        for label in SAMPLES:
            for path in archive_paths(label):
                print(f"{label.title()} — {path.name}: {'available' if path.is_file() else 'missing'}")
    stage(3, "What the two records tell us",
          "The listener CSV counts accepted requests. The packet capture records the requests that crossed the loopback interface.")
    primary = collect_live(output, "health-checks", health_checks=True, **capture_options) if live else Sample(
        "beacon", "beacon", "archived", *archive_paths("beacon"))
    control = None if live else Sample("benign", "benign", "archived", *archive_paths("benign"))
    show_evidence(primary)
    if control:
        show_evidence(control)

    manifests = []
    for number, tool, explanation in (
        (4, "suricata", "The IDS reads the selected capture and emits HTTP, flow and alert records under its existing rules."),
        (5, "zeek", "Zeek records connections and HTTP transactions and can emit security notices under its loaded policy."),
    ):
        stage(number, f"{NAMES[tool]} offline replay", explanation)
        timeout = args.suricata_timeout if tool == "suricata" else TIMEOUT
        path = capture_trial(output, tool, primary.label, tools[tool], review, sample=primary, timeout=timeout)
        manifests.append((tool, path))
        show_trial(tool, path)
    stage(6, "The lab timing comparator",
          "The existing timing rule measures variation between requests and supplies a separate research result.")
    cutoff, context = presentation.load_setting(load_cutoff, calibration)
    print(f"Applied timing cutoff: {cutoff:.2%} ({context}).")
    show_timing(primary, cutoff)
    stage(7, "The irregular benign control",
          "We use the same tool profiles on a known benign capture. An attributed beacon classification here is a false positive.")
    if live:
        control = collect_live(output, "irregular-http", health_checks=False, **capture_options)
        show_evidence(control)
    for tool, info in tools.items():
        print(NAMES[tool])
        timeout = args.suricata_timeout if tool == "suricata" else TIMEOUT
        path = capture_trial(output, tool, control.label, info, review, sample=control, timeout=timeout)
        manifests.append((tool, path))
        show_trial(tool, path)
    show_timing(control, cutoff)
    stage(8, "Execution, visibility and detection matrix",
          "The matrix separates execution, evidence checks, HTTP visibility, security records and verdicts. "
          "Both security tools use the same replay input. Timing uses the original PCAP.")
    analysis = output / "analysis"
    import_args = ["analyze", str(analysis), "--origin", primary.origin, "--calibration", str(calibration)]
    for tool, path in manifests:
        import_args.extend((f"--{tool}-trial", str(path)))
    if experiment.main(import_args) == 130:
        raise KeyboardInterrupt
    matrix = analysis / "network-controls/comparison.json"
    if matrix.is_file():
        show_matrix(json.loads(matrix.read_text(encoding="utf-8")))
    else:
        presentation.result("The pipeline could not build the comparison matrix.", "INCONCLUSIVE")
    stage(9, "Detection gaps and limits",
          "These short loopback samples share one HTTP request format. Review the profile scope, capture visibility and attribution before interpreting alert silence.")
    print("A completed run can verify HTTP visibility and record zero security alerts while detection coverage remains unverified. "
          "An INCONCLUSIVE detection verdict does not by itself indicate an execution failure. "
          "NOT RUN means no trial executed. NOT APPLICABLE covers an out-of-scope profile or an expected benign negative.")
    stage(10, "Save the demonstration",
          "The comparison and raw evidence stay in this run directory. Word reports are optional.")
    if not matrix.is_file():
        return 1
    if args.reports:
        code = experiment.main(["report", str(output / "report"), "--from-run", str(analysis)])
        if code:
            return code
        presentation.result(f"Word reports saved to {output / 'report/reports'}.")
    else:
        presentation.result(f"Comparison saved to {matrix}.")
    return 1 if live and (primary.error or control.error) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new demo evidence directory")
    parser.add_argument("--mode", choices=("archived", "live"), default="archived")
    parser.add_argument("--no-pause", action="store_true")
    parser.add_argument("--reports", action="store_true", help="also generate the Word reports")
    parser.add_argument("--suricata-timeout", type=float, default=300, metavar="SECONDS")
    parser.add_argument("--normalize-checksums", action="store_true", help="replay verified checksum copies of fresh benign PCAPs")
    parser.add_argument("--suricata-config", type=Path, default=Path("/etc/suricata/suricata.yaml"))
    parser.add_argument("--suricata-rules", type=Path, default=Path("/var/lib/suricata/rules/suricata.rules"))
    parser.add_argument("--review", type=Path, help="optional reviewed tool profiles and signal IDs")
    try:
        args = parser.parse_args(argv)
        if args.normalize_checksums and args.mode != "live":
            parser.error("--normalize-checksums requires --mode live")
        if not math.isfinite(args.suricata_timeout) or args.suricata_timeout <= 0:
            parser.error("--suricata-timeout must be a positive finite number")
        return run(args)
    except KeyboardInterrupt:
        print("Demonstration interrupted. Evidence already written remains in the output directory.", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"Demonstration could not finish: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
