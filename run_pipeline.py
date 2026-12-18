"""Capture or replay loopback traffic and report against archived Module 1 evidence."""

import argparse
import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EVIDENCE = Path("docs/evidence")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Defensive subcommands: preflight, replay, observe, network, analyze, calibrate, report. "
        "See docs/ubuntu-validation.md."
    ))
    parser.add_argument("output_dir", type=Path, help="new directory for detector output and reports")
    parser.add_argument("--replay", action="store_true", help="analyze archived PCAP and CSV without capturing traffic")
    parser.add_argument("--duration", type=int, default=180, help="live beacon run time in seconds (default: 180)")
    parser.add_argument("--demo", "--present", action="store_true", help="narrate the run and pause at phase transitions")
    parser.add_argument("--observe", action="store_true", help="publish demo observations for the local dashboard")
    args = parser.parse_args()
    if args.duration <= 0:
        parser.error("--duration must be positive")
    if args.observe and not (args.demo and args.replay):
        parser.error("--observe requires --demo --replay")
    output = args.output_dir.resolve()

    pairs = {}
    emit = None
    try:
        output.mkdir(parents=True, exist_ok=False)
        if args.demo:
            from demo import presentation
            from detection.beacon_detector import load_cutoff, print_results, run as detect
            from detection.correlation.saved_evidence import rootkit_findings
            emit = presentation.observer(output) if args.observe else None
            if emit:
                emit("topology", {"mode": "archived" if args.replay else "live"})
                emit("activity", "Reviewing saved rootkit evidence")

            presentation.phase(
                "Reviewing the saved rootkit experiment",
                "We'll compare what ordinary system tools showed with what a separate kernel monitor recorded.", 1,
            )
            findings = rootkit_findings(ROOT / EVIDENCE / "full_demo_transcript.log",
                                       ROOT / "ebpf/ground_truth_logs/ground_truth_run.log")
            for finding, observation in zip(findings, (
                "The process was absent from the normal listing while the saved evidence showed it was still running.",
                "The module was absent from the normal listing after the kernel monitor recorded its load.",
            ), strict=True):
                presentation.result(f"{finding.technique_name}: {observation} This is the baseline verdict from the saved run.",
                                    finding.overall_status.value)
            if emit:
                emit("rootkit", [finding.to_dict() for finding in findings])
            presentation.pause("move to the traffic samples")
            if args.replay:
                presentation.phase(
                    "Locating saved recordings of local traffic",
                    "One recording contains repeated check-ins. The other is an irregular comparison sample.", 2,
                )
            else:
                presentation.phase(
                    "Recording local traffic",
                    "We'll capture repeated check-ins and then irregular requests so we can compare their timing.", 2,
                )

        for label, archive in (("beacon", "beacon_pcap"), ("benign", "benign_http")):
            if emit:
                emit("activity", f"{'Opening archived' if args.replay else 'Recording local'} {label} sample")
            if args.replay:
                pair = (EVIDENCE / f"{archive}_checkins.csv", EVIDENCE / f"{archive}_run.pcap")
            else:
                run = output / label
                options = ["--benign"] if label == "benign" else ["--duration", str(args.duration)]
                if args.demo:
                    options.append("--demo")
                subprocess.run(
                    [sys.executable, "module2-c2-beacon/capture_run.py", str(run), *options], cwd=ROOT, check=True,
                )
                pair = (run / "checkins.csv", run / "traffic.pcap")

            pairs[label] = pair
            if args.demo:
                for path in pair:
                    (ROOT / path).stat()
                if emit:
                    from demo.run_module2_demo import Sample, show_evidence

                    show_evidence(Sample(label, label, "archived", pair[1], pair[0]), emit)
                continue
            with (output / f"{label}_detector.log").open("x", encoding="utf-8", newline="\n") as log:
                for path in pair:
                    verdict = subprocess.check_output(
                        [sys.executable, "-m", "detection.beacon_detector", str(path)], cwd=ROOT, text=True,
                    )
                    print(verdict, end="", flush=True)
                    log.write(verdict + "\n")

        if args.demo:
            presentation.result("Both saved recordings are available." if args.replay else "Both local captures finished.")
            presentation.phase(
                "Comparing the gaps between requests",
                "The timing rule flags samples whose intervals vary by less than its cutoff or meet it exactly.", 3,
            )
            cutoff, context = presentation.load_setting(load_cutoff)
            print(f"Timing cutoff: {cutoff:.2%} ({context}).", flush=True)
            for label, pair in pairs.items():
                with (output / f"{label}_detector.log").open("x", encoding="utf-8", newline="\n") as log:
                    for path, view in zip(pair, ("listener log", "packet recording"), strict=True):
                        detections = detect(ROOT / path, cutoff=cutoff)
                        print_results(path, cutoff, detections, stream=log)
                        log.write("\n")
                        sample = "Repeated check-ins" if label == "beacon" else "Irregular comparison"
                        presentation.timing_results(detections, cutoff, f"{sample} ({view})")
                        if emit:
                            for detection in detections:
                                emit("timing", {"sample": f"{sample} ({view})", "cutoff": cutoff, **detection.to_dict()})
            presentation.pause("review what will go into the reports")
            presentation.phase(
                "Preparing the Word reports",
                "The reports preserve the observations and verdicts so they can be checked after the presentation.", 4,
            )
            presentation.pause("generate the reports")

        beacon_csv, beacon_pcap = pairs["beacon"]
        report_command = [
            sys.executable, "module3-reporting/generate_report.py",
            "--beacon-log", str(beacon_csv), "--beacon-pcap", str(beacon_pcap),
            "--output-dir", str(output / "reports"),
        ]
        if args.demo:
            if emit:
                emit("activity", "Generating Word reports")
            subprocess.run(report_command, cwd=ROOT, check=True, capture_output=True, text=True)
            from docx import Document

            rows = Document(output / "reports/summary.docx").tables[0].rows[1:]
            presentation.result(f"Saved {len(rows)} technique reports and a combined summary.")
            print("\nFINAL SUMMARY\nTechnique                         | Evidence       | Verdict")
            for row in rows:
                name, technique_id, status = (cell.text for cell in row.cells)
                evidence = "Saved lab" if technique_id == "T1014" else (
                    "Saved loopback" if args.replay else "Live loopback"
                )
                print(f"{name:<33} | {evidence:<14} | {presentation.verdict(status)}")
            if emit:
                emit("activity", "Demo complete")
        else:
            subprocess.run(report_command, cwd=ROOT, check=True)
    except (ValueError, csv.Error) as exc:
        if emit:
            emit("activity", f"Demo stopped: {exc}")
        if not args.demo:
            raise
        parser.exit(1, f"Presentation could not evaluate the evidence: {exc}\n")
    except (OSError, subprocess.CalledProcessError) as exc:
        if emit:
            emit("activity", f"Demo stopped: {exc}")
        if args.demo and isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            print(exc.stderr, file=sys.stderr, end="")
        parser.exit(1, f"Pipeline failed: {exc}\n")


if __name__ == "__main__":
    from detection.experiment import COMMANDS

    if len(sys.argv) > 1 and sys.argv[1] in COMMANDS:
        from detection.experiment import main as defensive

        raise SystemExit(defensive(sys.argv[1:]))
    main()
