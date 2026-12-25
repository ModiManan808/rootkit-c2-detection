"""Defensive subcommands for run_pipeline.py."""

import argparse
import csv
import json
import os
import runpy
import signal
import subprocess
import sys
from pathlib import Path

from demo import presentation
from detection import tracee_observe
from detection.adapters.tracee_adapter import MODES, comparison_rows, events_file
from detection.beacon_detector import load_cutoff
from detection.calibration import DEFAULT_CONFIG, read_config, save_section
from detection.correlation.lifecycle_evidence import import_journal
from detection.correlation.network_controls import comparison as compare_network_controls, snapshot_trial
from detection.detection_result import EvidenceOrigin
from detection.experiment_analysis import baseline_observations, calibration_notes, network_observations
from detection.run_manifest import Run, fingerprint, utc, verified_run, write_json
from ebpf import preflight, run_lifecycle

ROOT = Path(__file__).resolve().parent.parent
ARCHIVE = ROOT / "docs/evidence"
COMMANDS = ("preflight", "replay", "observe", "network", "analyze", "calibrate", "report")
REPORT = "module3-reporting/generate_report.py"
ARCHIVED_BEACON_CUTOFF = 0.40


def freeze(run, selected=None):
    path = selected or DEFAULT_CONFIG
    if selected and not path.is_file():
        raise ValueError(f"Selected calibration file is unavailable: {path}")
    output = run.root / "calibration/applied.json"
    config = read_config(path)
    write_json(output, config)
    run.register("calibration", output)
    run.data["configuration"]["calibration"] = {
        "selection": "explicit file" if selected else "repository defaults",
        "source": path.resolve().as_posix() if path.is_file() else None,
        "sections": sorted(config),
    }
    return output


def current_inputs(run):
    return {key: run.root / value for key, value in run.data["inputs"].items()}


def tracee_inputs(inputs):
    return comparison_rows(*(inputs.get(f"tracee-{mode}") for mode in MODES), strict=False)


def optional_tracee(run, args):
    if args.tracee:
        directory = run.root / "tracee" / args.tracee
        try:
            info = tracee_observe.collect(directory, args.tracee_bin, args.tracee, args.duration, args.ready_timeout,
                                         progress=args.tracee_progress)
        finally:
            if (directory / "trial.json").is_file():
                run.register("tracee-benign", directory / "trial.json")
        run.stage("tracee", info["status"], info["reason"])


def preflight_experiment(run, args):
    if not args.skip_bcc:
        checks = preflight.check()
        write_json(run.root / "lifecycle/preflight.json", checks)
        run.stage("lifecycle", "NOT RUN" if checks["errors"] else "PASS", " ".join(checks["errors"]) or None)
    if args.tracee:
        info, reason = tracee_observe.probe(args.tracee_bin, args.tracee)
        write_json(run.root / "tracee/preflight.json", info)
        run.stage("tracee", "NOT RUN" if reason else "PASS", reason)


def observe_experiment(run, args):
    window_start = utc() if args.baseline_progress is not None else None
    run.data["configuration"].update(duration=args.duration, ready_timeout=args.ready_timeout,
                                     tracee=args.tracee, skip_bcc=args.skip_bcc)
    if not args.skip_bcc:
        directory = run.root / "lifecycle"
        calibration = freeze(run, args.calibration)
        code = run_lifecycle.run(directory, args.duration, args.ready_timeout, calibration=calibration)
        status = json.loads((directory / "status.json").read_text(encoding="utf-8"))
        if (directory / "trial.jsonl").is_file():
            run.register("lifecycle", directory / "trial.jsonl")
            run.data["configuration"]["lifecycle_origin"] = "live"
        run.register("lifecycle-status", directory / "status.json")
        if args.baseline_progress is not None:
            args.baseline_progress({**status, "tool": "bcc"})
        if code == 130:
            raise KeyboardInterrupt
        verdict = {"telemetry-valid": "PASS", "not-run": "NOT RUN"}.get(status["status"], "INCONCLUSIVE")
        run.stage("lifecycle", verdict, status.get("reason"))
    optional_tracee(run, args)
    if window_start is not None:
        from detection import baseline_live

        baseline_live.collect(run, (window_start, utc()), args.baseline_progress)


def import_network(run, args):
    for view in ("csv", "pcap"):
        selected = getattr(args, view)
        if selected:
            suffix = selected.suffix.lower()
            if suffix not in ((".csv",) if view == "csv" else (".pcap", ".pcapng")):
                raise ValueError(f"Unexpected {view} input extension: {selected}")
            run.copy(view, selected, f"network/{view}{suffix}")


def network_experiment(run, args):
    freeze(run, args.calibration)
    if args.csv or args.pcap:
        import_network(run, args)
        label = args.label
        origin = args.origin
    else:
        if args.label not in ("unknown", "benign"):
            raise ValueError("The defensive capture produces only an irregular benign workload.")
        output = run.root / "network"
        command = [sys.executable, str(ROOT / "module2-c2-beacon/capture_run.py"), str(output), "--benign"]
        if os.name == "posix":
            with run_lifecycle.managed(command, cwd=ROOT) as child:
                if child.wait(timeout=120):
                    raise subprocess.CalledProcessError(child.returncode, command)
        else:
            subprocess.run(command, check=True, timeout=120, cwd=ROOT)
        run.register("csv", output / "checkins.csv")
        run.register("pcap", output / "traffic.pcap")
        label = "benign"
        origin = "live"
    run.data["configuration"].update(network_label=label, evidence_origin=origin)
    analyze_inputs(run, args)


def import_lifecycle(run, args):
    if not args.lifecycle_journal:
        return
    run.copy("lifecycle", args.lifecycle_journal, "lifecycle/trial.jsonl")
    run.data["configuration"]["lifecycle_origin"] = args.lifecycle_origin
    if not args.lifecycle_corroboration:
        return
    source = args.lifecycle_corroboration
    target = run.copy("corroboration", source, "lifecycle/review/review.json")
    try:
        name = json.loads(source.read_text(encoding="utf-8"))["evidence_path"]
        relative = Path(name)
        base = source.resolve().parent
        evidence = (base / relative).resolve()
        if (relative.is_absolute() or ".." in relative.parts or not evidence.is_relative_to(base)
                or evidence == source.resolve() or not evidence.is_file()
                or target.parent / relative == target):
            return
    except (KeyError, TypeError, OSError, RuntimeError, ValueError):
        return
    run.copy("corroboration-evidence", evidence, (target.parent / relative).relative_to(run.root))


def import_tracee(run, mode, source):
    folder = f"tracee/{mode}"
    target = run.copy(f"tracee-{mode}", source, f"{folder}/trial.json")
    try:
        name = json.loads(source.read_text(encoding="utf-8"))["events_file"]
        evidence = events_file(source, name)
        if target.name == name:
            return
    except (KeyError, TypeError, OSError, ValueError):
        return
    run.copy(f"tracee-{mode}-events", evidence, f"{folder}/{name}")


def analyze_experiment(run, args):
    freeze(run, args.calibration)
    import_lifecycle(run, args)
    import_network(run, args)
    run.data["configuration"].update(network_label=args.label, evidence_origin=args.origin)
    for mode, path in zip(MODES, (args.tracee_out_of_box, args.tracee_tuned), strict=True):
        if path:
            import_tracee(run, mode, path)
    for tool in ("auditd", "chkrootkit", "rkhunter"):
        if path := getattr(args, f"{tool}_log"):
            run.copy(tool, path, f"baseline-tools/{tool}.log")
    controls = [(tool, snapshot_trial(run, tool, index, path))
                for tool in ("suricata", "zeek")
                for index, path in enumerate(getattr(args, f"{tool}_trial"), 1)]
    analyze_inputs(run, args, controls=controls)


def analyze_inputs(run, args, *, controls=()):
    inputs = current_inputs(run)
    configuration = run.data["configuration"]
    lifecycle = None
    if "lifecycle" in inputs:
        trial = import_journal(inputs["lifecycle"], EvidenceOrigin(configuration["lifecycle_origin"]),
                               inputs.get("corroboration"))
        lifecycle = {"valid": trial.telemetry_valid, "reason": trial.telemetry_issue,
                     "corroboration_issue": trial.corroboration_issue, "header": trial.header,
                     "journal_sha256": trial.journal_sha256,
                     "findings": [row.to_dict() for row in trial.findings]}
        run.stage("lifecycle-import", "PASS" if trial.telemetry_valid else "INCONCLUSIVE", trial.telemetry_issue)
        if trial.corroboration_path:
            run.stage("corroboration", "INCONCLUSIVE" if trial.corroboration_issue else "PASS",
                      trial.corroboration_issue)
    tracee = tracee_inputs(inputs)
    if any(key in inputs for key in ("tracee-out-of-box", "tracee-tuned")):
        issues = any(status == "INCONCLUSIVE" for rows in tracee.values() for _, status, _ in rows)
        run.stage("tracee-import", "INCONCLUSIVE" if issues else "PASS")
    cutoff = load_cutoff(inputs["calibration"])
    configuration["network_cutoff"] = cutoff
    network = network_observations(inputs, cutoff, configuration.get("network_label", "unknown"))
    run.stage("network", network["status"], network.get("reason") or network.get("control"))
    if controls:
        findings = compare_network_controls(controls, cutoff, EvidenceOrigin(args.origin))
        comparison_path = run.root / "network-controls/comparison.json"
        write_json(comparison_path, findings)
        run.register("network-controls", comparison_path)
        inconclusive = any(row["status"] == "inconclusive" for row in findings)
        all_unrun = all(row["status"] == "not run" for row in findings if row["source"] != "beacon_detector")
        status = "INCONCLUSIVE" if inconclusive else "NOT RUN" if all_unrun else "PASS"
        run.stage("network-controls", status, "See network-controls/comparison.json.")
    baseline = baseline_observations(inputs)
    destination = run.root / "analysis.json"
    write_json(destination, {"origin": configuration.get("evidence_origin", "external"), "lifecycle": lifecycle,
                              "network": network, "baseline": baseline, "tracee": tracee})
    run.register("analysis", destination)
    if args.demo:
        presentation.result("Saved the source-specific observations and timing decisions.", network["status"])


def calibration_experiment(run, args):
    output = run.root / "calibration/fitted.json"
    args_for_fit = (args.provenance, args.provisional)
    if args.benign:
        samples = {}
        for label in ("benign", "beacon"):
            samples[label] = [
                run.copy(f"{label}-{index}", source, f"calibration/samples/{label}-{index}{source.suffix.lower()}")
                for index, source in enumerate(getattr(args, label), 1)
            ]
        fitter = runpy.run_path(str(ROOT / "module2-c2-beacon/calibrate_threshold.py"))["calibrate"]
        save_section(output, "beacon", fitter(samples["benign"], samples["beacon"], *args_for_fit))
    if args.module_journal:
        journals = [run.copy(f"module-journal-{index}", source, f"calibration/samples/module-{index}.jsonl")
                    for index, source in enumerate(args.module_journal, 1)]
        fitter = runpy.run_path(str(ROOT / "module1-rootkit/calibrate_grace_period.py"))["calibrate"]
        save_section(output, "module", fitter(journals, *args_for_fit))
    run.register("calibration", output)
    run.data["configuration"]["calibration"] = {"selection": "fit saved for explicit use", "provenance": args.provenance}
    run.stage("calibration", "PASS")


def build_report(run, inputs, configuration, *, source=None):
    network = {}
    baseline = {}
    notes = []
    readiness_notes = []
    missing_notes = []
    if "analysis" in inputs:
        analysis = json.loads(inputs["analysis"].read_text(encoding="utf-8"))
        network, baseline = analysis["network"], analysis["baseline"]
        notes.append(f"Declared origin of the selected analysis inputs — {analysis['origin'].upper()}.")
    kernel_notes = [f"{name} saved log — {row['status']}. {row['reason']}"
                    + (f" Tool indicators: {row['indicators']}." if "indicators" in row else "")
                    for name, row in baseline.items()]
    for tool in baseline:
        if tool in inputs:
            kernel_notes.append(f"{tool} evidence — {inputs[tool].as_posix()}")
    for tool in ("auditd", "chkrootkit", "rkhunter"):
        key = f"baseline-{tool}"
        if key in inputs:
            observed = json.loads(inputs[key].read_text(encoding="utf-8"))
            duration = observed.get("elapsed")
            window = observed.get("observation_window") or [observed.get("started_at"), observed.get("ended_at")]
            kernel_notes.append(
                f"{tool} selected benign observation — {observed.get('status', 'unrecorded')}. "
                f"{observed.get('reason', '')} Duration: {f'{duration:g} s' if isinstance(duration, (int, float)) else 'unrecorded'}. "
                f"Version: {observed.get('version') or 'unrecorded'}. "
                f"Window: {' to '.join(str(value or 'unrecorded') for value in window)}. "
                f"Indicators: {observed.get('indicators') if observed.get('indicators') is not None else 'unrecorded'}. "
                f"{observed.get('scope') or 'Host observations only.'} Record {inputs[key].as_posix()}."
            )
            if observed.get("command"):
                kernel_notes.append(f"{tool} recorded command: {' '.join(observed['command'])}.")
    if "tracee-benign" in inputs:
        info = json.loads(inputs["tracee-benign"].read_text(encoding="utf-8"))
        kernel_notes.append(f"Tracee benign observation ({info['mode']}) — {info['status']}. {info['reason']}")
        kernel_notes.append(f"Tracee {info['version']} · kernel {info['kernel']} · host BTF {info['btf']} · "
                            f"host kallsyms {info['kallsyms']} · measured lost events {info['lost_events']}. "
                            f"Observation record {inputs['tracee-benign'].as_posix()}.")
        if isinstance(info.get("elapsed"), (int, float)):
            kernel_notes.append(f"Tracee measured observation duration: {info['elapsed']:g} s.")
        if info.get("workload_line") is not None:
            kernel_notes.append(f"Tracee matched the benign exec for PID {info.get('workload_pid')} "
                                f"in event log line {info['workload_line']}.")
    if "lifecycle-status" in inputs:
        observed = json.loads(inputs["lifecycle-status"].read_text(encoding="utf-8"))
        kernel_notes.append(f"Managed lifecycle observation — {observed['status']}. {observed.get('reason') or ''} "
                            f"Record {inputs['lifecycle-status'].as_posix()}.")
        readiness_notes.append("The managed lifecycle observation has its own prerequisite and startup diagnostics. "
                               f"See {inputs['lifecycle-status'].as_posix()}.")
    network_notes = []
    if network and (network["views"] or network["status"] != "NOT RUN"):
        network_notes.append(f"Supplied timing sample ({network['label']}) — {network['status']}. "
                             f"{network.get('reason') or network.get('control') or ''}")
        for view, rows in network["views"].items():
            if view in inputs:
                network_notes.append(f"{view.upper()} — {inputs[view].as_posix()}")
            for row in rows:
                facts = row["raw_output"]
                variation = facts["relative_stdev"]
                spread = f"{variation:.2%}" if variation is not None else "unavailable"
                network_notes.append(f"{view.upper()} {facts['source']} — {row['status'].upper()}, "
                                     f"{facts['check_ins']} check-ins, mean gap {facts['mean_seconds']:.2f} s, "
                                     f"relative standard deviation {spread}. {row['notes']}.")
    if not any(key in inputs for key in ("csv", "pcap")):
        missing_notes.append("No standalone CSV or PCAP was supplied for selected-run timing analysis. "
                             + ("The comparison table uses the captures bundled with the individual control trials."
                                if "network-controls" in inputs else "The historical timing verdict remains in the archive section."))
    if source and source["mode"] == "preflight":
        for stage, result in source.get("stages", {}).items():
            readiness_notes.append(f"{stage} — {result['status']}. {result.get('detail') or ''}")
    elif "network-controls" in inputs:
        readiness_notes.append("Separate network readiness and harmless positive-control runs were not supplied to this report. "
                               "Execution and visibility of the selected comparison are recorded in the comparison table.")
    if not readiness_notes and not any(key in inputs for key in ("tracee-benign", "lifecycle-status")):
        readiness_notes.append("No separate tool readiness evidence was supplied to this report.")
    config = read_config(inputs["calibration"]) if "calibration" in inputs else {}
    calibration = calibration_notes(config)
    if "calibration" in inputs:
        calibration.append(f"Applied configuration {inputs['calibration'].as_posix()}. "
                           f"SHA-256 {fingerprint(inputs['calibration'])}.")
    if "network_cutoff" in configuration:
        calibration.append(f"Selected-run timing cutoff {configuration['network_cutoff']:.2%}. "
                           "The historical HTTP verdict uses the archived 40% cutoff.")
    archived = {}
    for key, archive_source, filename in (
        ("archive-transcript", ARCHIVE / "full_demo_transcript.log", "transcript.log"),
        ("archive-ebpf", ROOT / "ebpf/ground_truth_logs/ground_truth_run.log", "ebpf.log"),
        ("archive-csv", ARCHIVE / "beacon_pcap_checkins.csv", "beacon.csv"),
        ("archive-pcap", ARCHIVE / "beacon_pcap_run.pcap", "beacon.pcap"),
    ):
        archived[key] = run.copy(key, inputs.get(key, archive_source), f"archive/{filename}")
    generator = runpy.run_path(str(ROOT / REPORT))["generate"]
    generator(
        run.root / "reports", archived["archive-transcript"], archived["archive-ebpf"], archived["archive-csv"],
        archived["archive-pcap"], beacon_cutoff=ARCHIVED_BEACON_CUTOFF,
        lifecycle_journal=inputs.get("lifecycle"), lifecycle_corroboration=inputs.get("corroboration"),
        lifecycle_origin=EvidenceOrigin(configuration.get("lifecycle_origin", "external")),
        tracee_rows=tracee_inputs(inputs),
        network_comparison=json.loads(inputs["network-controls"].read_text(encoding="utf-8"))
        if "network-controls" in inputs else None,
        archived_primary=True,
        selected_network=network,
        report_context={"report_id": run.data["id"], "run": source or run.data,
                        "source": run.data.get("source_run")},
        research_sections={"Tool readiness": readiness_notes, "Missing or unsupplied evidence": missing_notes,
                           "Calibration provenance": calibration},
        research_notes={"rootkit_process_hiding": kernel_notes, "rootkit_module_hiding": kernel_notes,
                        "http_beaconing": notes + network_notes,
                        "summary": list(dict.fromkeys(notes + kernel_notes + network_notes))},
    )
    run.stage("report", "PASS")


def replay_experiment(run, args):
    freeze(run, args.calibration)
    run.copy("csv", ARCHIVE / "beacon_pcap_checkins.csv", "network/archived.csv")
    run.copy("pcap", ARCHIVE / "beacon_pcap_run.pcap", "network/archived.pcap")
    run.copy("auditd", ARCHIVE / "auditd_module_load.log", "baseline-tools/auditd.log")
    run.copy("rkhunter", ARCHIVE / "rkhunter_full_scan.log", "baseline-tools/rkhunter.log")
    run.data["configuration"].update(network_label="archived beacon", evidence_origin="archived")
    analyze_inputs(run, args)
    build_report(run, current_inputs(run), run.data["configuration"])


def report_experiment(run, args):
    data, inputs, digest = verified_run(args.from_run)
    if data["mode"] == "report":
        raise ValueError("Use the evidence-producing run as the report source.")
    run.data["source_run"] = {"id": data["id"], "mode": data["mode"],
                              "path": args.from_run.resolve().as_posix(), "manifest_sha256": digest}
    run.data["configuration"] = data["configuration"]
    build_report(run, inputs, data["configuration"], source=data)


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    for mode in COMMANDS:
        command = commands.add_parser(mode)
        command.add_argument("output", type=Path, help="new evidence directory")
        command.add_argument("--demo", "--present", action="store_true")
        command.add_argument("--no-pause", action="store_true")
        if mode in ("preflight", "observe"):
            command.add_argument("--tracee", choices=MODES)
            command.add_argument("--tracee-bin", default=os.environ.get("TRACEE", "tracee"))
            command.add_argument("--skip-bcc", action="store_true")
        if mode == "observe":
            command.add_argument("--duration", type=int, default=10)
            command.add_argument("--ready-timeout", type=int, default=30)
        if mode in ("observe", "replay", "network", "analyze"):
            command.add_argument("--calibration", type=Path)
        if mode in ("network", "analyze"):
            command.add_argument("--csv", type=Path)
            command.add_argument("--pcap", type=Path)
            command.add_argument("--label", choices=("benign", "beacon", "unknown"), default="unknown")
            command.add_argument("--origin", choices=[o.value for o in EvidenceOrigin], default="external")
        if mode == "analyze":
            command.add_argument("--lifecycle-journal", type=Path)
            command.add_argument("--lifecycle-origin", choices=[o.value for o in EvidenceOrigin], default="external")
            command.add_argument("--lifecycle-corroboration", type=Path)
            for flag in ("tracee-out-of-box", "tracee-tuned", "auditd-log", "chkrootkit-log", "rkhunter-log"):
                command.add_argument(f"--{flag}", type=Path)
            for tool in ("suricata", "zeek"):
                command.add_argument(f"--{tool}-trial", type=Path, action="append", default=[],
                                     help="offline trial JSON; repeat for separate captures")
        if mode == "calibrate":
            command.add_argument("--benign", nargs="+", type=Path)
            command.add_argument("--beacon", nargs="+", type=Path)
            command.add_argument("--module-journal", nargs="+", type=Path)
            command.add_argument("--provenance", required=True)
            command.add_argument("--provisional", action="store_true")
        if mode == "report":
            command.add_argument("--from-run", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.mode in ("preflight", "observe") and args.skip_bcc and not args.tracee:
        parser.error("--skip-bcc requires --tracee")
    if args.mode == "observe" and min(args.duration, args.ready_timeout) <= 0:
        parser.error("observation timings must be positive")
    if args.mode == "analyze" and args.lifecycle_corroboration and not args.lifecycle_journal:
        parser.error("--lifecycle-corroboration requires --lifecycle-journal")
    if args.mode == "calibrate" and (bool(args.benign) != bool(args.beacon) or not (args.benign or args.module_journal)):
        parser.error("provide both --benign and --beacon, or --module-journal")
    if args.mode == "report" and args.output.resolve().is_relative_to(args.from_run.resolve()):
        parser.error("the report directory must be outside the source run")
    return args


def main(argv, *, tracee_progress=None, baseline_progress=None):
    args = parse(argv)
    args.tracee_progress = tracee_progress
    args.baseline_progress = baseline_progress
    handlers = {"preflight": preflight_experiment, "observe": observe_experiment, "replay": replay_experiment,
                "network": network_experiment, "analyze": analyze_experiment, "calibrate": calibration_experiment,
                "report": report_experiment}
    run = None
    code = 0
    interrupted = False

    def terminate(signum, frame):
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        run = Run(args.output, args.mode)
        run.stage(args.mode, "RUNNING")
        if args.demo:
            presentation.phase(f"{args.mode.capitalize()} defensive evidence",
                               "This step records observations and preserves their limitations for review.")
            if not args.no_pause:
                presentation.pause(f"start {args.mode}")
        handlers[args.mode](run, args)
        stages = [value["status"] for value in run.data["stages"].values() if value["status"] != "RUNNING"]
        if args.mode in ("preflight", "observe") and any(status in ("NOT RUN", "INCONCLUSIVE") for status in stages):
            code = 1
        if "INCONCLUSIVE" in stages:
            code = 1
        run.data["status"] = "INCONCLUSIVE" if code else "PASS"
        if run.data["stages"][args.mode]["status"] == "RUNNING":
            run.stage(args.mode, run.data["status"])
    except KeyboardInterrupt:
        interrupted = True
        code = 130
        if run:
            run.data["status"] = "INTERRUPTED"
            run.stage(args.mode, "INTERRUPTED", "Interrupted by the operator.")
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, csv.Error, subprocess.SubprocessError) as exc:
        code = 1
        print(f"{args.mode} failed: {exc}", file=sys.stderr)
        if run:
            run.data["status"] = "FAILED"
            run.stage(args.mode, "FAILED", str(exc))
    finally:
        try:
            if run:
                run.finish()
        except (OSError, ValueError) as exc:
            print(f"Cannot finalize evidence: {exc}", file=sys.stderr)
            code = code or 1
        finally:
            signal.signal(signal.SIGTERM, previous)
    if run:
        if args.demo:
            for stage, state in run.data["stages"].items():
                presentation.result(f"{stage}: {state['detail'] or 'See the saved evidence.'}", state["status"])
        print(f"{run.data.get('status', 'INCONCLUSIVE')} — {run.root / 'manifest.json'}")
    return code
