"""Check installed defensive tools with an offline benign recording."""

import argparse
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

from demo import run_module2_demo as demo
from detection.capture_provenance import verify_checksum_copy
from detection.correlation.network_controls import trial_result
from detection.detection_result import EvidenceOrigin
from detection.run_manifest import fingerprint, write_json
from detection.lab_network import HOST_ONLY, PORT, lab_pair

RULE = ('alert http any any -> any any (msg:"LAB HTTP pipeline check"; http.method; content:"POST"; '
        'http.uri; content:"/check-in"; startswith; endswith; sid:9900001; rev:1;)\n')
POLICY = '''@load base/frameworks/notice
module LabReadiness;
export { redef enum Notice::Type += { HarmlessHTTP }; }
event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
    {
    if (method == "POST" && unescaped_URI == "/check-in")
        NOTICE([$note=HarmlessHTTP, $msg="LAB HTTP pipeline check", $conn=c,
                $identifier=cat(c$uid)]);
    }
'''


def run(output, args):
    output.mkdir(parents=True)
    review = demo.read_config(args.review) if args.review else {}
    raw, listener = demo.archive_paths("benign")
    raw = Path(shutil.copyfile(raw, output / "benign-input.pcap"))
    sample = demo.Sample("production-profile", "benign", "archived", raw, listener)
    problem = None
    try:
        verify_checksum_copy(raw, raw)
    except ValueError as exc:
        try:
            binary = shutil.which("tcprewrite")
            if not binary:
                raise ValueError("Checksum correction requires tcprewrite.") from exc
            derived, record = demo.normalize_capture(raw, binary)
            sample = replace(sample, replay_pcap=derived, normalization=record)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            problem = str(exc)
    results = {}
    if args.source:
        source, target = lab_pair(args.source, args.endpoint, args.subnet)
        network = dict(source=source, target=target, port=args.port)
        try:
            demo.listener_evidence(network)
            results["Kali listener"] = {"status": "READY FOR OBSERVATION", "endpoint": network}
        except (OSError, ValueError, demo.HTTPException) as exc:
            results["Kali listener"] = {"status": "NOT RUN", "reason": str(exc), "endpoint": network}
        try:
            binary = shutil.which("dumpcap")
            if not binary:
                raise ValueError("dumpcap is unavailable.")
            from scapy.all import resolve_iface

            if args.source not in resolve_iface(args.interface).ips.get(4, []):
                raise ValueError("The selected interface does not carry the Ubuntu source address.")
            probe = subprocess.run([binary, "-L", "-i", args.interface], check=True, timeout=10,
                                   capture_output=True, text=True)
            results["dumpcap"] = {"status": "READY FOR OBSERVATION", "output": probe.stdout}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            results["dumpcap"] = {"status": "NOT RUN", "reason": str(exc), "diagnostics": getattr(exc, "stderr", None)}
    for tool in ("suricata", "zeek"):
        info = demo.preflight(tool, output, args)
        result = results[tool] = {"version": info["version"], "profile": info["profile_hashes"],
                                  "reason": info["reason"] or problem, "status": "NOT RUN"}
        if info["reason"] or problem:
            if problem and not info["reason"]:
                result["status"] = "INCONCLUSIVE"
            continue
        diagnostic = output / f"{tool}-configuration.log"
        if tool == "suricata":
            command = [info["binary"], "-c", str(info["configuration"]), "--dump-config",
                       "--set", "unix-command.enabled=no", "--set", "detect.sgh-mpm-caching=no"]
        else:
            command = [info["binary"], "-N"]
        try:
            with diagnostic.open("xb") as log:
                command_status = subprocess.run(command, cwd=output, stdout=log, stderr=subprocess.STDOUT, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            result.update(status="INCONCLUSIVE", reason=str(exc))
            continue
        result["configuration_diagnostic"] = {"file": diagnostic.name, "sha256": fingerprint(diagnostic),
                                               "exit": command_status.returncode, "command": command}
        baseline = demo.capture_trial(output, tool, "benign", dict(info, audit_loaded=True), review, sample=sample,
                                      timeout=args.timeout)
        result["baseline"] = trial_result(tool, baseline, EvidenceOrigin.ARCHIVED)[0].to_dict()
        policy = output / ("positive-control.rules" if tool == "suricata" else "positive-control.zeek")
        policy.write_text(RULE if tool == "suricata" else POLICY, encoding="utf-8")
        control = dict(info, **({"rules": policy} if tool == "suricata" else {"policy": policy}))
        probe = demo.capture_trial(output, tool, "benign", control, {},
                                   sample=replace(sample, name="pipeline-positive"), timeout=args.timeout)
        facts = trial_result(tool, probe, EvidenceOrigin.ARCHIVED)[0].raw_output
        identity = "9900001" if tool == "suricata" else "LabReadiness::HarmlessHTTP"
        result["pipeline_positive"] = {"execution": facts["collection"], "evidence": facts["collection_valid"],
                                       "visible": facts["visible_http"], "expected": facts["expected_http"],
                                       "id": identity, "count": facts["logged_signals"].get(identity, 0),
                                       "profile_sha256": fingerprint(policy)}
        observed = result["baseline"]["raw_output"]
        complete = (command_status.returncode == 0 and observed["collection_valid"]
                    and observed["visible_http"] == observed["expected_http"] and observed["visible_http"] > 0
                    and (tool != "zeek" or "policy_inventory" in observed["files"])
                    and facts["collection_valid"] and facts["visible_http"] == observed["expected_http"]
                    and result["pipeline_positive"]["count"] > 0)
        result["status"] = "READY FOR OBSERVATION" if complete else "INCONCLUSIVE"
        if not complete:
            result["reason"] = (f"Configuration inventory exit {command_status.returncode}. "
                                f"Profile HTTP visibility {observed['visible_http']}/{observed['expected_http']}. "
                                f"Positive control {facts['visible_http']}/{facts['expected_http']} HTTP, "
                                f"{result['pipeline_positive']['count']} matching security records. "
                                f"{result['baseline']['notes']}")
    write_json(output / "readiness.json", results)
    for tool, result in results.items():
        print(f"{tool}: {result['status']}")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--suricata-config", type=Path, required=True)
    parser.add_argument("--suricata-rules", type=Path, required=True)
    parser.add_argument("--review", type=Path)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--source")
    parser.add_argument("--endpoint")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--subnet", default=str(HOST_ONLY))
    parser.add_argument("--interface")
    args = parser.parse_args()
    if (bool(args.source) != bool(args.endpoint) or (args.source and not args.interface)
            or not 1024 <= args.port <= 65535 or not 1 <= args.timeout <= 600):
        parser.error("Use valid lab addresses, an interface, a nonprivileged port and a timeout from 1 to 600 seconds.")
    run(args.output.resolve(), args)


if __name__ == "__main__":
    main()
