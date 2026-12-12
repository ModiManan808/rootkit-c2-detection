"""Flag regular HTTP check-in timing in a listener CSV or lab packet capture."""

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, pstdev

from detection.calibration import DEFAULT_CONFIG, setting
from detection.detection_result import DetectionResult, DetectionStatus, Tier

MIN_INTERVALS = 10


def read_csv(log_path: Path):
    arrivals = defaultdict(list)
    with log_path.open(newline="", encoding="utf-8") as log_file:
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
    return arrivals


def read_pcap(log_path: Path):
    try:
        from scapy.all import IP, TCP, PcapReader, Scapy_Exception
    except ImportError as exc:
        raise ValueError("install Scapy to read packet captures") from exc

    arrivals = defaultdict(list)
    seen = set()
    try:
        with log_path.open("rb") as capture, PcapReader(capture) as packets:
            for packet in packets:
                if IP not in packet or TCP not in packet:
                    continue
                ip, tcp = packet[IP], packet[TCP]
                if ip.dst != "127.0.0.1" or tcp.dport != 8765:
                    continue
                # shortcut: request line must fit in its first segment, use TCP reassembly for broader captures
                if not bytes(tcp.payload).startswith(b"POST /check-in HTTP/1."):
                    continue
                request = (ip.src, tcp.sport, tcp.seq)
                if request not in seen:
                    seen.add(request)
                    arrivals[ip.src].append(datetime.fromtimestamp(float(packet.time), timezone.utc))
    except Scapy_Exception as exc:
        raise ValueError(f"invalid packet capture: {exc}") from exc
    return arrivals


def timing_stats(log_path: str | Path):
    path = Path(log_path)
    arrivals = read_pcap(path) if path.suffix.lower() in {".pcap", ".pcapng"} else read_csv(path)

    for source, timestamps in sorted(arrivals.items()):
        timestamps.sort()
        intervals = [(end - start).total_seconds() for start, end in zip(timestamps, timestamps[1:])]
        mean_seconds = mean(intervals) if intervals else 0.0
        relative_stdev = pstdev(intervals) / mean_seconds if mean_seconds > 0 else None
        yield {
            "source": source,
            "check_ins": len(timestamps),
            "intervals": len(intervals),
            "mean_seconds": mean_seconds,
            "relative_stdev": relative_stdev,
        }


def load_cutoff(path: Path = DEFAULT_CONFIG) -> float:
    return float(setting(path, "beacon", "relative_stdev_cutoff", 0.40))


def run(log_path: str | Path, *, cutoff: float | None = None) -> list[DetectionResult]:
    if cutoff is None:
        cutoff = load_cutoff()
    results = []
    for stats in timing_stats(log_path):
        relative_stdev = stats["relative_stdev"]
        if stats["intervals"] < MIN_INTERVALS:
            status = DetectionStatus.MISSED
            notes = f"at least {MIN_INTERVALS} intervals required"
        elif relative_stdev is None:
            status = DetectionStatus.MISSED
            notes = "timestamps have zero time span"
        elif relative_stdev <= cutoff:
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
            raw_output=stats,
            notes=notes,
        ))
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log_path", type=Path)
    parser.add_argument("--calibration", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args()
    try:
        cutoff = load_cutoff(args.calibration)
        results = run(args.log_path, cutoff=cutoff)
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(1, f"Could not read check-in evidence: {exc}\n")

    print(f"Evidence: {args.log_path.as_posix()}")
    print(f"Relative standard deviation cutoff: {cutoff:.2%}")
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
