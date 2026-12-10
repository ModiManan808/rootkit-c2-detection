import csv
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detection.beacon_detector import run
from detection.detection_result import DetectionStatus


class BeaconDetectorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.log_path = Path(directory.name) / "checkins.csv"

    def write_log(self, rows):
        with self.log_path.open("w", newline="", encoding="utf-8") as log_file:
            writer = csv.writer(log_file)
            writer.writerow(("timestamp", "source"))
            writer.writerows(rows)

    def test_distinguishes_sources_with_the_same_mean_gap(self):
        rows = []
        for source, gaps in (
            ("127.0.0.1", [5, 8, 12, 15] * 3),
            ("127.0.0.2", [1, 1, 1, 37] * 3),
        ):
            timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
            rows.append((timestamp.isoformat(), source))
            for gap in gaps:
                timestamp += timedelta(seconds=gap)
                rows.append((timestamp.isoformat(), source))
        self.write_log(reversed(rows))

        regular, bursty = run(self.log_path)
        self.assertEqual(regular.status, DetectionStatus.DETECTED)
        self.assertEqual(bursty.status, DetectionStatus.MISSED)
        self.assertEqual(regular.raw_output["mean_seconds"], 10)
        self.assertEqual(bursty.raw_output["mean_seconds"], 10)

    def test_short_and_zero_span_logs_are_missed(self):
        row = ("2026-01-01T00:00:00+00:00", "127.0.0.1")
        for count, message in ((1, "at least"), (11, "zero time span")):
            with self.subTest(count=count):
                self.write_log([row] * count)
                result, = run(self.log_path)
                self.assertEqual(result.status, DetectionStatus.MISSED)
                self.assertIn(message, result.notes)

    def test_header_only_log_has_no_findings(self):
        self.write_log([])
        self.assertEqual(run(self.log_path), [])

    def test_malformed_timestamp_is_rejected(self):
        self.write_log([("2026-01-01T00:00:00", "127.0.0.1")])
        with self.assertRaisesRegex(ValueError, "line 2"):
            run(self.log_path)
