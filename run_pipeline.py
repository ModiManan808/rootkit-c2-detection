"""Capture or replay loopback traffic and report against archived Module 1 evidence."""

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EVIDENCE = Path("docs/evidence")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="new directory for detector output and reports")
    parser.add_argument("--replay", action="store_true", help="analyze archived PCAP and CSV without capturing traffic")
    parser.add_argument("--duration", type=int, default=180, help="live beacon run time in seconds (default: 180)")
    args = parser.parse_args()
    if args.duration <= 0:
        parser.error("--duration must be positive")
    output = args.output_dir.resolve()

    pairs = {}
    try:
        output.mkdir(parents=True, exist_ok=False)
        for label, archive in (("beacon", "beacon_pcap"), ("benign", "benign_http")):
            if args.replay:
                pair = (EVIDENCE / f"{archive}_checkins.csv", EVIDENCE / f"{archive}_run.pcap")
            else:
                run = output / label
                options = ["--benign"] if label == "benign" else ["--duration", str(args.duration)]
                subprocess.run(
                    [sys.executable, "module2-c2-beacon/capture_run.py", str(run), *options], cwd=ROOT, check=True,
                )
                pair = (run / "checkins.csv", run / "traffic.pcap")

            with (output / f"{label}_detector.log").open("x", encoding="utf-8", newline="\n") as log:
                for path in pair:
                    verdict = subprocess.check_output(
                        [sys.executable, "-m", "detection.beacon_detector", str(path)], cwd=ROOT, text=True,
                    )
                    print(verdict, end="", flush=True)
                    log.write(verdict + "\n")
            pairs[label] = pair

        beacon_csv, beacon_pcap = pairs["beacon"]
        subprocess.run(
            [
                sys.executable, "module3-reporting/generate_report.py",
                "--beacon-log", str(beacon_csv), "--beacon-pcap", str(beacon_pcap),
                "--output-dir", str(output / "reports"),
            ],
            cwd=ROOT,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Pipeline failed: {exc}\n")


if __name__ == "__main__":
    main()
