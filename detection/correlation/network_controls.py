"""Validate saved network-control trials and attribute tool output to lab requests."""

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from sys import float_info

from detection.adapters import suricata_adapter, zeek_adapter
from detection.beacon_detector import MIN_INTERVALS, pcap_check_ins, read_csv, run as timing_detector
from detection.capture_provenance import read_checksum_provenance, verify_checksum_copy
from detection.detection_result import DetectionResult, DetectionStatus as Status, EvidenceOrigin, Tier
from detection.run_manifest import artifact, fingerprint
from detection.lab_network import HOST_ONLY, LOOPBACK, PORT, evidence_key, lab_pair, reconcile_remote

TOOLS = {"suricata": suricata_adapter, "zeek": zeek_adapter}
LOGS = {"suricata": {"eve"}, "zeek": {"conn", "http", "notice"}}
# Flow starts and HTTP log timestamps may bracket the request on each short lab connection.
JOIN_SECONDS = 1


def read_manifest(path):
    trial = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(trial, dict) or type(trial.get("schema")) is not int
            or trial["schema"] != 1 or not isinstance(trial.get("files"), dict)):
        raise ValueError("Expected a schema-1 network control trial with a files object.")
    return trial


def trial_files(path, trial):
    used = {path.name.casefold()}
    for role, descriptor in trial["files"].items():
        if not isinstance(descriptor, dict):
            raise ValueError(f"{role} needs a file and SHA-256.")
        name = descriptor.get("file")
        if (not isinstance(name, str) or not name or any(char in name for char in "/\\:")
                or name.casefold() in used or role not in {
                    "capture", "listener", "configuration", "rules", "diagnostics", "eve", "conn", "http", "notice",
                    "raw_capture", "normalization", "listener_transfer", "policy", "policy_inventory",
                }):
            raise ValueError(f"Invalid or duplicate evidence filename or role: {name!r} ({role}).")
        used.add(name.casefold())
        yield role, name, descriptor.get("sha256")


def snapshot_trial(run, tool, index, path):
    folder = Path("network-controls") / tool / str(index)
    prefix = f"control-{tool}-{index}"
    target = run.copy(prefix, path, folder / "trial.json")
    try:
        for role, name, _ in trial_files(target, read_manifest(target)):
            try:
                source = artifact(path.parent, name)
            except ValueError:
                continue  # Retain the trial record; analysis will explain the missing artifact.
            run.copy(f"{prefix}-{role}", source, folder / name)
    except ValueError:
        pass  # The invalid record remains available for review.
    return target


def reverse(endpoint):
    if endpoint is not None:
        src, sport, dst, dport = endpoint
        return dst, dport, src, sport
    return None


def match_logs(tool, records, requests, signals, facts):
    def request_for(row):
        return [stamp for stamp in requests.get(row.endpoint, ()) if abs(row.timestamp - stamp) <= JOIN_SECONDS]

    lower = min(stamp for stamps in requests.values() for stamp in stamps) - JOIN_SECONDS
    upper = max(stamp for stamps in requests.values() for stamp in stamps) + JOIN_SECONDS
    flows = {(row.flow, row.endpoint) for row in records if row.kind == "flow" and request_for(row)}
    visible = set()
    by_flow = defaultdict(set)
    for row in records:
        if row.kind != "http" or (tool == "zeek" and (row.flow, row.endpoint) not in flows):
            continue
        stamps = request_for(row)
        if len(stamps) == 1:
            key = row.endpoint, stamps[0]
            visible.add(key)
            if row.flow is not None:
                by_flow[row.flow].add((key, row.transaction))
    linked = {key for group in by_flow.values() for key, _ in group}
    facts.update(visible_http=len(visible), linked_http=len(linked), visible_flows=len({endpoint for _, endpoint in flows}))

    for row in records:
        if row.kind != "alert":
            continue
        facts["raw_alerts"] += 1
        logged = facts["logged_signals"]
        logged[row.signal] = logged.get(row.signal, 0) + 1
        if tool == "suricata" and row.signal == "2200074":
            facts["checksum_alerts"] += 1
            continue
        if row.signal not in signals:
            continue
        eligible = [
            (key, tx) for key, tx in by_flow.get(row.flow, ())
            if (row.transaction is None or row.transaction == tx)
            and (row.endpoint in (key[0], reverse(key[0])) or (tool == "zeek" and row.endpoint is None))
        ]
        if len(eligible) != 1 or not lower <= row.timestamp <= upper:
            facts["unattributed_reviewed_alerts"] += 1
            continue
        facts["attributed"].append({"id": row.signal, "class": signals[row.signal], "line": row.line, "flow": row.flow})


def trial_result(tool, path, origin):
    facts = dict(label="unknown", version=None, collection="unknown", exit_code=None, collection_valid=False, capability="unknown",
                 capture_sha256=None, configuration_sha256=None, expected_http=None, visible_http=0, visible_flows=0,
                 raw_alerts=0, checksum_alerts=0, logged_signals={}, unattributed_reviewed_alerts=0, attributed=[], control=None)
    result = DetectionResult("T1071.001", "HTTP beaconing", tool, Tier.CORRELATION, Status.INCONCLUSIVE,
                             facts, path.as_posix(), evidence_origin=origin)
    capture = None
    try:
        trial = read_manifest(path)
        if "origin" in trial:
            result.evidence_origin = EvidenceOrigin(trial["origin"])
        label, version, collection = (trial.get(key) for key in ("label", "version", "collection"))
        if isinstance(label, str) and label in ("beacon", "benign"):
            facts["label"] = label
        if isinstance(trial.get("sample"), str):
            facts["sample"] = trial["sample"]
        if isinstance(version, str) and version.strip():
            facts["version"] = version
        if not isinstance(collection, str) or collection not in ("complete", "incomplete", "not-run"):
            raise ValueError("Invalid collection state.")
        facts["collection"] = collection
        facts["exit_code"] = trial.get("exit_code")
        elapsed = trial.get("elapsed_seconds")
        if type(elapsed) in (int, float) and 0 <= elapsed <= float_info.max:
            facts["elapsed_seconds"] = elapsed
        if trial.get("tool") != tool or facts["label"] == "unknown":
            raise ValueError("Expected the selected tool and an explicit beacon or benign label.")
        network = trial.get("network")
        source, target, port = None, LOOPBACK, PORT
        if network is not None:
            if (not isinstance(network, dict) or label != "benign"
                    or not isinstance(network.get("interface"), str) or not network["interface"].strip()):
                raise ValueError("A distributed trial requires a benign label and capture interface.")
            source, target = lab_pair(network.get("source"), network.get("target"), network.get("subnet", HOST_ONLY))
            port = network.get("port", PORT)
            if type(port) is not int or not 1024 <= port <= 65535:
                raise ValueError("Invalid distributed listener port.")
            facts["network"] = network
        files = {}
        facts["files"] = {}
        declared = sorted(trial_files(path, trial), key=lambda item: item[0] != "capture")
        for role, name, digest in declared:
            file = artifact(path.parent, name)
            if fingerprint(file) != digest:
                raise ValueError(f"SHA-256 mismatch for {role}.")
            files[role] = file
            facts["files"][role] = file.as_posix()
            if role == "configuration":
                facts["configuration_sha256"] = digest
            if role in ("rules", "policy", "policy_inventory"):
                facts[f"{role}_sha256"] = digest
            if role == "capture":
                facts["capture_sha256"] = digest
        if trial.get("input_valid") is False:
            result.notes = str(trial.get("reason") or "Capture did not reconcile.")
            return result, None
        capture = files.get("capture")
        if {"raw_capture", "normalization"} & files.keys():
            capture = None  # Do not send an unverified derivative to the timing comparator.
            if label != "benign" or not {"capture", "listener", "raw_capture", "normalization"} <= files.keys():
                raise ValueError("A replay derivative requires a benign label, listener CSV, original PCAP and provenance.")
            provenance = read_checksum_provenance(files["raw_capture"], files["capture"], files["normalization"])
            facts.update(raw_capture_sha256=provenance["raw_sha256"],
                         replay_operation=provenance["operation"], replay_tool_version=provenance["version"])
            capture = files["raw_capture"]
        requests = defaultdict(list)
        if capture is not None:
            original = capture
            capture = None
            for endpoints, stamp in pcap_check_ins(original, target, source, port):
                requests[endpoints].append(stamp)
            if network:
                if "listener" not in files:
                    raise ValueError("Distributed trial is missing the Kali listener CSV.")
                reconcile_remote((stamp for stamps in requests.values() for stamp in stamps), files["listener"], source)
                if "listener_transfer" in files:
                    transfer = json.loads(files["listener_transfer"].read_text(encoding="utf-8"))
                    if not isinstance(transfer, dict):
                        raise ValueError("Invalid Kali transfer record.")
                    evidence_key(transfer.get("run"), transfer.get("workload"))
                    if (transfer["workload"] != facts.get("sample")
                            or transfer.get("sha256") != fingerprint(files["listener"])
                            or any(transfer.get(key) != value for key, value in network.items())):
                        raise ValueError("Kali listener transfer provenance does not match the trial.")
                if "raw_capture" not in files:
                    verify_checksum_copy(original, original)
                facts["listener_http"] = sum(map(len, requests.values()))
            elif "listener" in files:
                observed = Counter()
                for endpoints, stamps in requests.items():
                    observed[endpoints[0]] += len(stamps)
                if observed != {ip: len(stamps) for ip, stamps in read_csv(files["listener"]).items()}:
                    raise ValueError("Listener and PCAP check-in counts differ by source.")
                facts["listener_http"] = sum(observed.values())
            facts["pcap_http"] = sum(map(len, requests.values()))
            facts["http_endpoints"] = sorted({(client, server, port) for client, _, server, port in requests})
            capture = original
        if collection == "not-run":
            result.status = Status.NOT_RUN
            result.notes = str(trial.get("reason") or "No tool execution recorded.")
            return result, capture
        if collection != "complete" or type(trial.get("exit_code")) is not int or trial["exit_code"] != 0:
            reason = f" {trial['reason']}" if trial.get("reason") else ""
            raise ValueError(f"Offline collection did not complete successfully (exit {trial.get('exit_code')}).{reason}")
        required = LOGS[tool] | {"capture", "configuration"}
        if not required <= files.keys() or not facts["version"] or files["configuration"].stat().st_size == 0:
            raise ValueError(f"Missing version or required trial evidence ({', '.join(sorted(required - files.keys()))}).")
        capability = trial.get("capability")
        if capability not in ("configured", "not-configured", "unknown"):
            raise ValueError("Invalid detection capability.")
        facts["capability"] = capability
        coverage = trial.get("coverage_note")
        if not isinstance(coverage, str) or not coverage.strip():
            raise ValueError("Record why the ruleset or policy covers this trial, or why coverage is uncertain.")
        facts["coverage_note"] = coverage
        signals = trial.get("signals", {})
        if not isinstance(signals, dict) or any(v not in ("beacon", "related") for v in signals.values()):
            raise ValueError("Signals must map exact tool IDs to beacon or related.")
        if tool == "suricata" and "2200074" in signals:
            raise ValueError("Suricata SID 2200074 is a checksum diagnostic and cannot establish beacon coverage.")
        if capability == "configured" and "beacon" not in signals.values():
            raise ValueError("Configured beacon coverage requires at least one reviewed beacon signal ID.")
        if capability == "not-configured" and "beacon" in signals.values():
            raise ValueError("Beacon signal mapping conflicts with the declared coverage.")

        facts["expected_http"] = sum(map(len, requests.values()))
        records = list(TOOLS[tool].read(files))
        facts["collection_valid"] = True
        if not requests:
            result.notes = "The capture contains no eligible lab HTTP check-ins."
            result.status = Status.NOT_APPLICABLE
            return result, capture
        match_logs(tool, records, requests, signals, facts)
        if facts["visible_http"] != facts["expected_http"]:
            raise ValueError("HTTP visibility does not cover all captured lab check-ins.")
        if facts["unattributed_reviewed_alerts"]:
            raise ValueError("A reviewed alert could not be uniquely linked to a captured transaction.")
        if capability == "unknown":
            raise ValueError("Applicability of the configured detection profile is unverified.")
        if capability == "configured" and facts["linked_http"] != facts["expected_http"]:
            raise ValueError("Eligible HTTP transactions lack tool flow identifiers.")

        classes = {entry["class"] for entry in facts["attributed"]}
        if "beacon" in classes:
            result.status = Status.DETECTED
            result.notes = "A reviewed beacon signal matched a captured transaction."
            if label == "benign":
                facts["control"] = "false positive"
        elif "related" in classes:
            result.status = Status.PARTIAL
            result.notes = "A related security signal matched a captured transaction."
        elif capability == "not-configured":
            result.status = Status.NOT_APPLICABLE
            result.notes = "Traffic was visible. Relevant detection capability was outside the recorded profile."
        elif label == "benign":
            result.status = Status.NOT_APPLICABLE
            result.notes = "No attributable beacon classification on the benign control."
            facts["control"] = "expected negative"
        else:
            result.status = Status.MISSED
            result.notes = "Eligible beacon traffic was visible and the declared detection profile produced no attributed alert."
    except (OSError, ValueError, OverflowError, csv.Error) as exc:
        result.notes = str(exc)
    return result, capture


def timing_result(capture, label, digest, cutoff, origin, network=None):
    rows = timing_detector(capture, cutoff=cutoff, **(
        {"target": network["target"], "source": network["source"], "port": network.get("port", PORT)} if network else {}
    ))
    facts = dict(label=label, capture_sha256=digest, control=None, cutoff=cutoff)
    if network:
        facts["network"] = network
    if not rows or any(row.raw_output["intervals"] < MIN_INTERVALS or row.raw_output["relative_stdev"] is None for row in rows):
        status = Status.INCONCLUSIVE
        note = "Capture lacks eligible timing intervals."
    else:
        states = {row.status for row in rows}
        status = next(iter(states)) if len(states) == 1 else Status.PARTIAL
        facts["expected_http"] = facts["visible_http"] = sum(row.raw_output["check_ins"] for row in rows)
        note = f"Existing lab timing classifier at {cutoff:.2%} cutoff."
        if label == "benign":
            facts["control"] = {Status.DETECTED: "false positive", Status.MISSED: "expected negative"}.get(status)
            if status is Status.MISSED:
                status = Status.NOT_APPLICABLE
                note += " Native timing verdict MISSED on the known benign control."
    return DetectionResult("T1071.001", "HTTP beaconing", "beacon_detector", Tier.ADAPTER, status,
                           facts, capture.as_posix(), notes=note, evidence_origin=origin)


def comparison(trials, cutoff, origin):
    findings = []
    captures = {}
    labels = defaultdict(set)

    def original_digest(row):
        return row.raw_output.get("raw_capture_sha256") or row.raw_output.get("capture_sha256")

    for tool, path in trials:
        result, capture = trial_result(tool, path, origin)
        findings.append(result)
        digest = original_digest(result)
        if digest and capture:
            labels[digest].add(result.raw_output["label"])
            captures[digest] = capture
    for digest, capture in captures.items():
        rows = [row for row in findings if original_digest(row) == digest]
        if len(labels[digest]) != 1:
            for row in rows:
                row.status = Status.INCONCLUSIVE
                row.notes = "The same capture was given conflicting workload labels."
                row.raw_output["control"] = None
            continue
        label = next(iter(labels[digest]))
        networks = [row.raw_output.get("network") for row in rows]
        if any(network != networks[0] for network in networks):
            for row in rows:
                row.status = Status.INCONCLUSIVE
                row.notes = "The same capture was given conflicting network provenance."
                row.raw_output["control"] = None
            continue
        capture_origin = rows[0].evidence_origin
        sample = rows[0].raw_output.get("sample", label)
        for tool in sorted(TOOLS.keys() - {row.source for row in rows}):
            findings.append(DetectionResult("T1071.001", "HTTP beaconing", tool, Tier.CORRELATION, Status.NOT_RUN,
                                            dict(label=label, sample=sample, capture_sha256=digest), notes="No trial supplied.",
                                            evidence_origin=capture_origin))
        try:
            timing = timing_result(capture, label, digest, cutoff, capture_origin, networks[0])
            timing.raw_output["sample"] = sample
            findings.append(timing)
        except (OSError, ValueError, OverflowError) as exc:
            findings.append(DetectionResult("T1071.001", "HTTP beaconing", "beacon_detector", Tier.ADAPTER,
                                            Status.INCONCLUSIVE, dict(label=label, sample=sample, capture_sha256=digest),
                                            notes=str(exc), evidence_origin=capture_origin))
    return [finding.to_dict() for finding in findings]
