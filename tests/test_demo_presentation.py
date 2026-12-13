import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from docx import Document

import run_pipeline
from demo.presentation import verdict

ROOT = Path(__file__).resolve().parent.parent


class PresentationTests(unittest.TestCase):
    def command(self, *args, input_bytes=b""):
        return subprocess.run(
            [sys.executable, "-B", *args],
            cwd=ROOT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            input=input_bytes,
            capture_output=True,
            check=True,
        )

    def test_archived_demo_pauses_and_prints_the_actual_report_verdicts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "replay"
            proc = self.command("run_pipeline.py", str(output), "--demo", "--replay", input_bytes=b"\n\n\n")
            screen = proc.stdout.decode()
            steps = [screen.index(f"STEP {number} of 4") for number in range(1, 5)]
            self.assertEqual(steps, sorted(steps))
            self.assertEqual(screen.count("Press Enter"), 3)
            self.assertIn("saved rootkit experiment", screen)
            self.assertIn("Irregular comparison", screen)
            self.assertNotIn("\x1b[", screen)
            self.assertNotIn(b"UserWarning:", proc.stderr)
            table = Document(output / "reports/summary.docx").tables[0]
            summary = screen.split("FINAL SUMMARY", 1)[1]
            for row in table.rows[1:]:
                name, _, status = [cell.text for cell in row.cells]
                self.assertRegex(summary, rf"{name}\s*\| Saved (lab|loopback)\s*\| {status}")

    def test_normal_detector_output_is_byte_for_byte_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.json"
            proc = self.command(
                "-m", "detection.beacon_detector", "docs/evidence/beacon_pcap_run.pcap", "--calibration", str(path),
            )
        expected = (
            "Evidence: docs/evidence/beacon_pcap_run.pcap",
            "Relative standard deviation cutoff: 40.00%",
            "[DETECTED] 127.0.0.1 - likely C2 beacon",
            "  Check-ins: 19, intervals: 18",
            "  Mean gap: 9.74 s",
            "  Relative standard deviation: 23.20%",
            "",
        )
        self.assertEqual(proc.stdout, os.linesep.join(expected).encode())
        self.assertIn(b"using default relative_stdev_cutoff=0.4", proc.stderr)

    def test_normal_pipeline_forwards_output_without_pauses(self):
        stdout = io.StringIO()
        detector_output = ["Beacon CSV\n", "Beacon PCAP\n", "Benign CSV\n", "Benign PCAP\n"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "replay"
            with (
                patch("sys.argv", ["run_pipeline.py", str(output), "--replay"]),
                patch("builtins.input", side_effect=AssertionError("normal mode must not pause")),
                patch("run_pipeline.subprocess.check_output", side_effect=detector_output),
                patch("run_pipeline.subprocess.run", side_effect=lambda *args, **kwargs: print("Summary")),
                redirect_stdout(stdout),
            ):
                run_pipeline.main()
        self.assertEqual(stdout.getvalue().encode(), b"Beacon CSV\nBeacon PCAP\nBenign CSV\nBenign PCAP\nSummary\n")

    def test_demo_verdict_changes_when_the_actual_detector_verdict_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "calibration.json"
            path.write_text('{"beacon":{"relative_stdev_cutoff":0.0}}', encoding="utf-8")
            proc = self.command(
                "-m", "detection.beacon_detector", "docs/evidence/beacon_pcap_run.pcap",
                "--calibration", str(path), "--demo",
            )
        self.assertIn(b"RESULT: [MISSED] Supplied recording: 19 check-ins.", proc.stdout)
        self.assertIn(b"0.00% cutoff", proc.stdout)

    def test_terminal_colors_and_plain_text_fallback(self):
        with patch.dict(os.environ, {"TERM": "xterm"}, clear=True), patch("sys.stdout.isatty", return_value=True):
            self.assertEqual(verdict("detected"), "\x1b[32mDETECTED\x1b[0m")
            self.assertEqual(verdict("partial"), "\x1b[33mPARTIAL\x1b[0m")
            self.assertEqual(verdict("missed"), "\x1b[31mMISSED\x1b[0m")
            with patch.dict(os.environ, {"NO_COLOR": "1"}):
                self.assertEqual(verdict("detected"), "DETECTED")
