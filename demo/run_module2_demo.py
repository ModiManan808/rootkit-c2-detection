"""Present archived detection validation or live benign localhost observation."""

import argparse
import csv
import json
import math
import signal
import runpy
import shutil
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from itertools import islice
from hashlib import sha256
from uuid import uuid4
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from demo import presentation
from detection import experiment
from detection.beacon_detector import MIN_INTERVALS, load_cutoff, pcap_check_ins, read_csv, run as timing_detector
from detection.calibration import DEFAULT_CONFIG, read_config
from detection.capture_provenance import (
    CHECKSUM_OPERATION, PCAP_ENVELOPE, preserve_pcap_envelope, verify_checksum_copy, verify_pcap_envelope,
)
from detection.correlation.network_controls import trial_result
from detection.detection_result import EvidenceOrigin
from detection.lab_network import HOST_ONLY, LOOPBACK, PORT, evidence_key, lab_pair, reconcile_remote
from detection.run_manifest import fingerprint, utc, write_json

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
    network: dict | None = None

    def endpoints(self):
        return {key: self.network[key] for key in ("source", "target", "port") if key in self.network} if self.network else {}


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


def reviewed_scope(tool, info, review, network=None):
    entry = review.get(tool)
    fallback = {"capability": "unknown", "signals": {}}
    endpoints = {key: network[key] for key in ("source", "target")} if network else None
    if network and network.get("port", PORT) != PORT:
        endpoints["port"] = network["port"]
    if (not info["reason"] and isinstance(entry, dict) and entry.get("version") == info["version"]
            and all(entry.get(key) == value for key, value in info["profile_hashes"].items())
            and (not network or entry.get("endpoints") == endpoints)):
        return {key: entry.get(key) for key in ("capability", "signals", "coverage_note")}
    reason = ("Review does not match this executable, profile hashes or distributed endpoints." if entry
              else "No reviewed detection profile supplied. Alert coverage is unverified.")
    return dict(fallback, coverage_note=reason)


def capture_trial(output, tool, label, info, review, *, sample=None, timeout=TIMEOUT, emit=None):
    if sample is None:
        sample = Sample(label, label, "archived", *archive_paths(label))
    directory = output / "tool-runs" / f"{tool}-{sample.name}"
    directory.mkdir(parents=True)
    pcap, listener = sample.pcap, sample.listener
    files = {}
    trial = dict(schema=1, tool=tool, label=sample.label, origin=sample.origin, sample=sample.name, version=info["version"],
                 collection="not-run", exit_code=None, reason=info["reason"], files=files,
                 **reviewed_scope(tool, info, review, sample.network))
    if sample.network:
        trial["network"] = sample.network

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
            transfer = listener.with_name("listener-transfer.json")
            if sample.network and transfer.is_file():
                register("listener_transfer", Path(shutil.copyfile(transfer, directory / transfer.name)))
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
            if info.get("policy"):
                policy = Path(shutil.copyfile(info["policy"], directory / "positive-control.zeek"))
                register("policy", policy)
                command.append(f"./{policy.name}")
            logs = {"conn": "conn.log", "http": "http.log", "notice": "notice.log"}
            if info.get("audit_loaded"):
                command.append("policy/misc/loaded-scripts")
                logs["policy_inventory"] = "loaded_scripts.log"
        trial.update(collection="incomplete", command=command)
        diagnostics = directory / "engine.log"
        try:
            with diagnostics.open("xb") as log:
                if emit:
                    emit("tool-attempt", {"tool": tool, "sample": sample.name, "version": info["version"], "at": utc()})
                started = time.monotonic()
                try:
                    completed = subprocess.run(command, cwd=directory, stdin=subprocess.DEVNULL, stdout=log,
                                               stderr=subprocess.STDOUT, timeout=timeout)
                finally:
                    trial["elapsed_seconds"] = round(time.monotonic() - started, 3)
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
    excerpts = {}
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
            excerpts[kind] = raw[:650] + (" …" if len(raw) > 650 else "") if raw else "no record in this log."
            print(f"  {kind}: {excerpts[kind]}")
    return excerpts


def show_trial(tool, manifest, emit=None):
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
    excerpts = show_raw_logs(tool, manifest, facts.get("files", {}))
    if diagnostics := facts.get("files", {}).get("diagnostics"):
        print(f"Engine diagnostics: {diagnostics}")
    print(f"Trial record: {manifest}")
    if emit:
        if diagnostics:
            try:
                with Path(diagnostics).open("rb") as log:
                    excerpts["diagnostics"] = log.read(2000).decode("utf-8", errors="replace").strip()
            except OSError as exc:
                excerpts["diagnostics"] = f"Engine diagnostics unavailable: {exc}"
        trial = json.loads(manifest.read_text(encoding="utf-8"))
        emit("tool", {"row": result.to_dict(), "excerpts": excerpts, "elapsed_seconds": trial.get("elapsed_seconds"),
                      "at": utc()})


def status_label(status):
    return "NOT APPLICABLE" if status == "n/a" else status.upper()


def show_timing(sample, cutoff, emit=None):
    def unavailable(reason):
        presentation.result(reason, "INCONCLUSIVE")
        if emit:
            emit("timing", {"sample": sample.name, "notes": reason, "status": "inconclusive"})

    if sample.error:
        unavailable(sample.error)
        return
    try:
        rows = timing_detector(sample.pcap, cutoff=cutoff, **sample.endpoints())
    except (OSError, ValueError) as exc:
        unavailable(str(exc))
        return
    if not rows or any(row.raw_output["intervals"] < MIN_INTERVALS or row.raw_output["relative_stdev"] is None
                       for row in rows):
        unavailable(f"Insufficient timing evidence in {sample.name}.")
        return
    presentation.timing_results(rows, cutoff, f"{sample.origin.title()} {sample.name.replace('-', ' ')} PCAP")
    if emit:
        for row in rows:
            emit("timing", {"sample": sample.name, "cutoff": cutoff, **row.to_dict()})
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
    if derived.exists():
        raise ValueError("A corrected capture already exists for this run.")
    with TemporaryDirectory(dir=raw.parent) as work:
        rewritten = Path(work) / "rewritten.pcap"
        candidate = Path(work) / "verified.pcap"
        command = [binary, "--fixcsum", f"--infile={raw.name}", f"--outfile={rewritten.resolve()}"]
        with raw.with_name("tcprewrite.log").open("xb") as log:
            subprocess.run(command, cwd=raw.parent, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=60)
        preserve_pcap_envelope(raw, rewritten, candidate)
        verify_pcap_envelope(raw, candidate)
        verify_checksum_copy(raw, candidate)
        if fingerprint(raw) != raw_hash:
            raise ValueError("Raw capture changed during checksum normalization.")
        rewritten_sha256 = fingerprint(rewritten)
        candidate.replace(derived)
    record = raw.with_name("normalization.json")
    write_json(record, dict(operation=CHECKSUM_OPERATION, version=version_text, command=command,
                            envelope=PCAP_ENVELOPE, rewritten_sha256=rewritten_sha256,
                            raw_sha256=raw_hash, derived_sha256=fingerprint(derived)))
    return derived, record


def listener_evidence(network, run=None, sample=None):
    path = "/ready"
    if run is not None:
        evidence_key(run, sample)
        path = f"/evidence/{run}/{sample}"
    with closing(HTTPConnection(network["target"], network.get("port", PORT), timeout=5,
                                source_address=(network["source"], 0))) as connection:
        connection.request("GET", path)
        with connection.getresponse() as response:
            if run is None and response.status == 204:
                return None
            if run is None or response.status != 200:
                raise ValueError(f"Benign listener returned HTTP {response.status} for {path}.")
            content = response.read(8193)
            digest = sha256(content).hexdigest()
            if len(content) > 8192 or response.getheader("X-Evidence-SHA256") != digest:
                raise ValueError("Kali CSV size or digest could not be verified.")
    return content, {"path": path, "sha256": digest, "run": run, "workload": sample, **network}


def collect_live(output, name, *, health_checks, checksum_tool=None, network=None, emit=None,
                 automatic=None, managed=False):
    from scapy.error import Scapy_Exception

    directory = output / "captures" / name
    raw = directory / "traffic.pcap"
    listener = directory / "checkins.csv"
    reason = None
    derived = record = None
    if emit:
        emit("sample", name)
    try:
        headers = None
        if automatic:
            listener_evidence(network)
            headers = {"X-Lab-Run": automatic, "X-Lab-Workload": name}
        elif network:
            presentation.pause(f"start the Kali listener for {name} and confirm it is ready")
        capture_file = ROOT / "module2-c2-beacon/capture_run.py"
        capture = runpy.run_path(str(capture_file))["capture"]
        capture(directory, duration=0, benign=True, health_checks=health_checks, show_requests=True,
                emit=emit, headers=headers, use_dumpcap=managed, **(network or {}))
        if network:
            if automatic:
                content, provenance = listener_evidence(network, automatic, name)
                with listener.open("xb") as stream:
                    stream.write(content)
                write_json(directory / "listener-transfer.json", provenance)
            else:
                message = f"Stop the Kali listener and transfer its CSV to {listener}"
                print(message, flush=True)
                if emit:
                    emit("activity", message)
                presentation.pause("confirm the Kali CSV has been transferred")
            stamps = (stamp for _, stamp in pcap_check_ins(raw, network["target"], network["source"], network.get("port", PORT)))
            reconcile_remote(stamps, listener, network["source"])
            if not checksum_tool:
                verify_checksum_copy(raw, raw)
        if checksum_tool:
            derived, record = normalize_capture(raw, checksum_tool)
    except (OSError, RuntimeError, ValueError, HTTPException, Scapy_Exception, subprocess.SubprocessError) as exc:
        reason = f"{name} collection failed: {exc}"
        presentation.result(reason, "INCONCLUSIVE")
    return Sample(name, "benign", "live", raw, listener, reason, derived, record, network)


def show_evidence(sample, emit=None):
    snapshot = {"sample": sample.name, "origin": sample.origin, "label": sample.label,
                "listener": None, "pcap": None, "issue": sample.error}
    try:
        if sample.pcap.is_file():
            requests = pcap_check_ins(sample.pcap, **sample.endpoints())
            stamps = [stamp for _, stamp in islice(requests, 512)] if emit else []
            snapshot["pcap"] = len(stamps) + sum(1 for _ in requests)
            snapshot["request_times"] = [datetime.fromtimestamp(stamp, timezone.utc).isoformat() for stamp in stamps]
        if sample.listener.is_file():
            snapshot["listener"] = sum(map(len, read_csv(sample.listener).values()))
            snapshot["csv"] = sample.listener.read_text(encoding="utf-8")[:5000]
        accepted, captured = snapshot["listener"], snapshot["pcap"]
        presentation.result(f"{sample.name.replace('-', ' ').capitalize()}: listener {accepted}, packet capture {captured}.",
                            "INCONCLUSIVE" if sample.error or accepted != captured or not captured else None)
        print(f"  CSV {sample.listener}\n  PCAP {sample.pcap}")
        if sample.normalization:
            provenance = json.loads(sample.normalization.read_text(encoding="utf-8"))
            snapshot["normalization"] = {key: provenance[key] for key in ("raw_sha256", "derived_sha256", "operation")}
            print(f"  Diagnostic replay copy {sample.replay_pcap}\n  Provenance {sample.normalization}"
                  f"\n  Raw SHA-256 {provenance['raw_sha256']}\n  Replay SHA-256 {provenance['derived_sha256']}")
    except (OSError, ValueError, csv.Error) as exc:
        presentation.result(f"{sample.name}: {exc}", "INCONCLUSIVE")
        snapshot["issue"] = str(exc)
    if emit:
        diagnostics = sample.pcap.with_name("dumpcap.log")
        if sample.origin == "live" and diagnostics.is_file():
            with diagnostics.open("rb") as log:
                snapshot["diagnostics"] = log.read(2000).decode("utf-8", errors="replace")
        snapshot["reconciliation"] = (
            "inconclusive" if snapshot["issue"] or not snapshot["pcap"] or snapshot["pcap"] != snapshot["listener"]
            else "matched"
        )
        emit("evidence", snapshot)


def run(args):
    output = args.output.resolve()
    if any(output.is_relative_to(path) for path in (ARCHIVE, ROOT / "docs/reports", ROOT / "ebpf/ground_truth_logs")):
        raise ValueError("Choose an output outside the curated evidence and reports.")
    review = read_config(args.review) if args.review else {}
    if args.review and not args.review.is_file():
        raise ValueError(f"Review file is unavailable: {args.review}")
    capture_options = {}
    if args.managed_capture:
        capture_options["managed"] = True
    network = None
    if args.mode == "distributed":
        source, target = lab_pair(args.source, args.endpoint, args.subnet)
        network = dict(source=source, target=target, interface=args.interface, port=args.port, subnet=args.subnet)
        capture_options["network"] = network
        if args.automatic:
            capture_options.update(automatic=uuid4().hex, managed=args.managed_capture)
    if args.normalize_checksums:
        checksum_tool = shutil.which("tcprewrite")
        if not checksum_tool:
            raise ValueError("tcprewrite is unavailable on PATH. Install tcpreplay or choose unmodified raw replay.")
        capture_options["checksum_tool"] = str(Path(checksum_tool).resolve())
    output.mkdir(parents=True)
    emit = presentation.observer(output) if args.observe else None
    args.emit = emit
    if emit:
        args.observer_started = time.monotonic()
        topology = network or {}
        if args.mode == "live":
            from scapy.all import conf

            topology = {"source": LOOPBACK, "target": LOOPBACK, "port": PORT, "interface": str(conf.loopback_name)}
        emit("topology", {"mode": args.mode, "started_at": utc(), **topology})
        capture_options["emit"] = emit
    calibration = output / "calibration.json"
    write_json(calibration, read_config(DEFAULT_CONFIG))
    tools = {tool: preflight(tool, output, args) for tool in ("suricata", "zeek")}
    for tool, info in tools.items():
        message = info["reason"] or info["version"]
        presentation.result(f"{NAMES[tool]} preflight — {message}", "NOT RUN" if info["reason"] else None)
        if not info["reason"]:
            print("  " + ", ".join(f"{key}={value}" for key, value in info["profile_hashes"].items()))

    def stage(number, title, explanation):
        phase = {"key": ("question", "sources", "collect", "suricata", "zeek", "timing",
                         "control", "compare", "limits", "save")[number - 1],
                 "title": title, "why": explanation}
        if number > 1 and not args.no_pause:
            if emit:
                emit("next", phase)
                emit("activity", f"Waiting for the presenter before step {number}")
            presentation.pause(f"continue to step {number}")
        if emit:
            emit("phase", phase)
            emit("activity", title)
        presentation.phase(f"STEP {number} of 10 — {title}", explanation)

    live = args.mode != "archived"
    stage(1, "The research question",
          "A C2 beacon checks in with a command server for instructions. This demonstration evaluates existing controls.")
    if live:
        stage(2, "The live benign workloads",
              f"Both workloads use harmless {'host-only' if network else 'localhost'} HTTP. Periodic health checks can resemble beacon timing. "
              "Archived positive beacon evidence stays separate.")
    else:
        stage(2, "The saved laboratory evidence",
              "The labelled beacon and irregular benign recordings give each tool the same saved input.")
        for label in SAMPLES:
            for path in archive_paths(label):
                print(f"{label.title()} — {path.name}: {'available' if path.is_file() else 'missing'}")
    stage(3, "What the two records tell us",
          "The listener CSV counts accepted requests. The packet capture records requests on the selected interface.")
    primary = collect_live(output, "health-checks", health_checks=True, **capture_options) if live else Sample(
        "beacon", "beacon", "archived", *archive_paths("beacon"))
    control = None if live else Sample("benign", "benign", "archived", *archive_paths("benign"))
    show_evidence(primary, emit)
    if control:
        show_evidence(control, emit)

    manifests = []
    for number, tool, explanation in (
        (4, "suricata", "The IDS reads the selected capture and emits HTTP, flow and alert records under its existing rules."),
        (5, "zeek", "Zeek records connections and HTTP transactions and can emit security notices under its loaded policy."),
    ):
        stage(number, f"{NAMES[tool]} offline replay", explanation)
        timeout = args.suricata_timeout if tool == "suricata" else TIMEOUT
        path = capture_trial(output, tool, primary.label, tools[tool], review, sample=primary, timeout=timeout, emit=emit)
        manifests.append((tool, path))
        show_trial(tool, path, emit)
    stage(6, "The lab timing comparator",
          "The existing timing rule measures variation between requests and supplies a separate research result.")
    cutoff, context = presentation.load_setting(load_cutoff, calibration)
    print(f"Applied timing cutoff: {cutoff:.2%} ({context}).")
    show_timing(primary, cutoff, emit)
    stage(7, "The irregular benign control",
          "We use the same tool profiles on a known benign capture. An attributed beacon classification here is a false positive.")
    if live:
        control = collect_live(output, "irregular-http", health_checks=False, **capture_options)
        show_evidence(control, emit)
    for tool, info in tools.items():
        print(NAMES[tool])
        timeout = args.suricata_timeout if tool == "suricata" else TIMEOUT
        if emit:
            emit("phase", {"key": tool, "title": f"{NAMES[tool]} on the irregular control",
                           "why": "Compare the control's observed HTTP traffic with the tool's security findings."})
            emit("activity", f"Evaluating the irregular control with {NAMES[tool]}")
        path = capture_trial(output, tool, control.label, info, review, sample=control, timeout=timeout, emit=emit)
        manifests.append((tool, path))
        show_trial(tool, path, emit)
    show_timing(control, cutoff, emit)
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
        rows = json.loads(matrix.read_text(encoding="utf-8"))
        show_matrix(rows)
        if emit:
            emit("matrix", rows)
    else:
        presentation.result("The pipeline could not build the comparison matrix.", "INCONCLUSIVE")
    stage(9, "Detection gaps and limits",
          "These short lab samples share one HTTP request format. Review the profile scope, capture visibility and attribution before interpreting alert silence.")
    print("A completed run can verify HTTP visibility and record zero security alerts while detection coverage remains unverified. "
          "An INCONCLUSIVE detection verdict does not by itself indicate an execution failure. "
          "NOT RUN means no trial executed. NOT APPLICABLE covers an out-of-scope profile or an expected benign negative.")
    stage(10, "Save the demonstration",
          "The comparison and raw evidence stay in this run directory. Word reports are optional.")
    if not matrix.is_file():
        if emit:
            emit("activity", "Demo stopped without a comparison matrix")
        return 1
    if args.reports:
        code = experiment.main(["report", str(output / "report"), "--from-run", str(analysis)])
        if code:
            if emit:
                emit("activity", "Word report generation failed")
            return code
        presentation.result(f"Word reports saved to {output / 'report/reports'}.")
    else:
        presentation.result(f"Comparison saved to {matrix}.")
    if emit:
        emit("activity", "Demo complete" if not (primary.error or control.error) else "Demo finished with inconclusive evidence")
    return 1 if live and (primary.error or control.error) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new demo evidence directory")
    parser.add_argument("--mode", choices=("archived", "live", "distributed"), default="archived")
    parser.add_argument("--source", help="Ubuntu host-only IPv4 address")
    parser.add_argument("--endpoint", help="Kali host-only IPv4 address")
    parser.add_argument("--interface", help="Ubuntu capture interface")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--subnet", default=str(HOST_ONLY))
    parser.add_argument("--automatic", action="store_true", help="retrieve evidence from the persistent listener")
    parser.add_argument("--managed-capture", action="store_true", help="use the Ubuntu capture-only executable")
    parser.add_argument("--no-pause", action="store_true")
    parser.add_argument("--reports", action="store_true", help="also generate the Word reports")
    parser.add_argument("--observe", action="store_true", help="publish observations for the local dashboard")
    parser.add_argument("--suricata-timeout", type=float, default=300, metavar="SECONDS")
    parser.add_argument("--normalize-checksums", action="store_true", help="replay verified checksum copies of fresh benign PCAPs")
    parser.add_argument("--suricata-config", type=Path, default=Path("/etc/suricata/suricata.yaml"))
    parser.add_argument("--suricata-rules", type=Path, default=Path("/var/lib/suricata/rules/suricata.rules"))
    parser.add_argument("--review", type=Path, help="optional reviewed tool profiles and signal IDs")
    args = None
    try:
        args = parser.parse_args(argv)
        if args.normalize_checksums and args.mode == "archived":
            parser.error("--normalize-checksums is only for fresh benign captures")
        if args.mode == "distributed":
            if not all((args.source, args.endpoint, args.interface)) or (args.no_pause and not args.automatic):
                parser.error("distributed mode requires --source, --endpoint, --interface and either manual pauses or --automatic")
        elif any((args.source, args.endpoint, args.interface, args.automatic)):
            parser.error("network address and interface options require --mode distributed")
        if not 1024 <= args.port <= 65535 or (args.managed_capture and args.mode != "live" and not args.automatic):
            parser.error("use an unprivileged port and select live localhost or enable --automatic for managed capture")
        if not math.isfinite(args.suricata_timeout) or args.suricata_timeout <= 0:
            parser.error("--suricata-timeout must be a positive finite number")
        return run(args)
    except KeyboardInterrupt:
        if getattr(args, "emit", None):
            args.emit("activity", "Demo interrupted")
        print("Demonstration interrupted. Evidence already written remains in the output directory.", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        if getattr(args, "emit", None):
            args.emit("activity", f"Demo stopped: {exc}")
        print(f"Demonstration could not finish: {exc}", file=sys.stderr)
        return 1
    finally:
        if getattr(args, "observer_started", None) is not None:
            args.emit("run-ended", {"elapsed_seconds": round(time.monotonic() - args.observer_started, 2)})


if __name__ == "__main__":
    def interrupt(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, interrupt)
    raise SystemExit(main())
