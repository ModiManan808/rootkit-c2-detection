"""Fit a cutoff to labeled lab check-in runs."""

import argparse
import csv
import hashlib
import json
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.beacon_detector import MIN_INTERVALS, timing_stats
from detection.calibration import DEFAULT_CONFIG, save_section

MIN_SPLIT_PER_CLASS = 5
MIN_WILSON_NEGATIVES = 20


def sample_scores(paths: list[Path], seen: set[bytes]) -> list[dict]:
    samples = []
    for path in sorted(paths):
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
        fingerprint = digest.digest()
        if fingerprint in seen:
            raise ValueError(f"{path}: duplicate capture or log")
        seen.add(fingerprint)
        stats = list(timing_stats(path))
        if len(stats) != 1 or stats[0]["intervals"] < MIN_INTERVALS or stats[0]["relative_stdev"] is None:
            raise ValueError(f"{path}: expected one source with at least {MIN_INTERVALS} intervals and positive mean")
        samples.append({"file": path.as_posix(), **stats[0]})
    return samples


def wilson(false_positives: int, negatives: int) -> list[float]:
    proportion = false_positives / negatives
    z = 1.959963984540054
    denominator = 1 + z * z / negatives
    center = (proportion + z * z / (2 * negatives)) / denominator
    distance = z * math.sqrt((proportion * (1 - proportion) + z * z / (4 * negatives)) / negatives) / denominator
    return [max(0.0, center - distance), min(1.0, center + distance)]


def metrics(beacon: list[float], benign: list[float], cutoff: float, held_out: bool = False) -> dict:
    tp = sum(value <= cutoff for value in beacon)
    fp = sum(value <= cutoff for value in benign)
    return {
        "beacon_samples": len(beacon), "benign_samples": len(benign),
        "tp": tp, "fp": fp, "tn": len(benign) - fp, "fn": len(beacon) - tp,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / len(beacon), "fpr": fp / len(benign),
        "fpr_wilson_95": wilson(fp, len(benign)) if held_out and len(benign) >= MIN_WILSON_NEGATIVES else None,
    }


def fit_cutoff(beacon: list[float], benign: list[float]) -> float:
    values = sorted(set(beacon + benign))
    candidates = [0.0, *(low + (high - low) / 2 for low, high in zip(values, values[1:])), values[-1]]

    def score(cutoff):
        tp = sum(value <= cutoff for value in beacon)
        tn = sum(value > cutoff for value in benign)
        return tp * len(benign) + tn * len(beacon)

    return max(candidates, key=score)


def calibrate(benign_paths: list[Path], beacon_paths: list[Path], provenance: str, provisional: bool) -> dict:
    seen = set()
    benign = sample_scores(benign_paths, seen)
    beacon = sample_scores(beacon_paths, seen)
    holdout = min(len(benign), len(beacon)) >= MIN_SPLIT_PER_CLASS
    randomizer = random.Random(0)

    def split(samples):
        if not holdout:
            return samples, []
        shuffled = samples.copy()
        randomizer.shuffle(shuffled)
        count = math.ceil(len(samples) / 5)
        return shuffled[count:], shuffled[:count]

    benign_dev, benign_test = split(benign)
    beacon_dev, beacon_test = split(beacon)

    def scores(samples):
        return [sample["relative_stdev"] for sample in samples]

    cutoff = fit_cutoff(scores(beacon_dev), scores(benign_dev))
    notes = []
    if not holdout:
        notes.append("No held-out evaluation. Development scores describe fit only.")
    elif len(benign_test) < MIN_WILSON_NEGATIVES:
        notes.append(f"Wilson interval withheld with fewer than {MIN_WILSON_NEGATIVES} held-out benign runs.")
    return {
        "relative_stdev_cutoff": cutoff,
        "method": "development balanced accuracy; lowest candidate on ties",
        "provenance": provenance,
        "provisional": provisional or not holdout,
        "sample_sizes": {"benign": len(benign), "beacon": len(beacon)},
        "development": metrics(scores(beacon_dev), scores(benign_dev), cutoff),
        "held_out": metrics(scores(beacon_test), scores(benign_test), cutoff, held_out=True) if holdout else None,
        "samples": {
            "development_benign": benign_dev, "development_beacon": beacon_dev,
            "held_out_benign": benign_test, "held_out_beacon": beacon_test,
        },
        "notes": notes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benign", nargs="+", type=Path, required=True)
    parser.add_argument("--beacon", nargs="+", type=Path, required=True)
    parser.add_argument("--provenance", required=True, help="describe host and how runs were labeled")
    parser.add_argument("--provisional", action="store_true", help="label a dry run even if enough inputs exist for a split")
    parser.add_argument("--output", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args()
    try:
        result = calibrate(args.benign, args.beacon, args.provenance, args.provisional)
        save_section(args.output, "beacon", result)
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(1, f"Beacon calibration failed: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
