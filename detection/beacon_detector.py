"""Flag regular HTTP check-in timing in a listener CSV."""

import argparse
import csv
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean, pstdev

from detection.detection_result import DetectionResult, DetectionStatus, Tier

MIN_INTERVALS = 10
# shortcut: fixed lab cutoff for 5-15 s jitter, calibrate against real traffic before wider use
MAX_RELATIVE_STDEV = 0.40


def run(log_path: str | Path) -> list[DetectionResult]:
    arrivals = defaultdict(list)
    with Path(log_path).open(newline="", encoding="utf-8") as log_file:
        rows = csv.reader(log_file, strict=True)
        if next(rows, None) != ["timestamp", "source"]:
            raise ValueError("expected a timestamp,source CSV header")
        for row in rows:
            try:
                timestamp_text, source = row
                timestamp = datetime.fromisoformat(timestamp_text)
                if timestamp.utcoffset() is None or not source.strip():
                    raise ValueError
            except ValueError as exc:
                raise ValueError(f"invalid timestamp or source on line {rows.line_num}") from exc
            arrivals[source].append(timestamp)

    results = []
    for source, timestamps in sorted(arrivals.items()):
        timestamps.sort()
        intervals = [(end - start).total_seconds() for start, end in zip(timestamps, timestamps[1:])]
        mean_seconds = mean(intervals) if intervals else 0.0
        relative_stdev = pstdev(intervals) / mean_seconds if mean_seconds > 0 else None

        if len(intervals) < MIN_INTERVALS:
            status = DetectionStatus.MISSED
            notes = f"at least {MIN_INTERVALS} intervals required"
        elif relative_stdev is None:
            status = DetectionStatus.MISSED
            notes = "timestamps have zero time span"
        elif relative_stdev <= MAX_RELATIVE_STDEV:
            status = DetectionStatus.DETECTED
            notes = "likely C2 beacon"
        else:
            status = DetectionStatus.MISSED
            notes = "intervals exceed the relative standard deviation cutoff"

        results.append(DetectionResult(
            technique_id="T1071.001",
            technique_name="HTTP beaconing",
            source="beacon_detector",
            tier=Tier.ADAPTER,
            status=status,
            evidence_path=str(log_path),
            raw_output={
                "source": source,
                "check_ins": len(timestamps),
                "intervals": len(intervals),
                "mean_seconds": mean_seconds,
                "relative_stdev": relative_stdev,
            },
            notes=notes,
        ))
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log_path", type=Path)
    args = parser.parse_args()
    try:
        results = run(args.log_path)
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(1, f"Could not read check-in log: {exc}\n")

    print(f"Evidence: {args.log_path.as_posix()}")
    print(f"Relative standard deviation cutoff: {MAX_RELATIVE_STDEV:.0%}")
    if not results:
        print("[MISSED] No check-ins")
    for result in results:
        stats = result.raw_output
        print(f"[{result.status.value.upper()}] {stats['source']} - {result.notes}")
        print(f"  Check-ins: {stats['check_ins']}, intervals: {stats['intervals']}")
        if stats["relative_stdev"] is not None:
            print(f"  Mean gap: {stats['mean_seconds']:.2f} s")
            print(f"  Relative standard deviation: {stats['relative_stdev']:.2%}")


if __name__ == "__main__":
    main()
