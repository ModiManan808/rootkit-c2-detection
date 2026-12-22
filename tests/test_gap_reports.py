import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from docx import Document

from detection.correlation.saved_evidence import beacon_finding, rootkit_findings
from detection.detection_result import DetectionStatus

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "docs/evidence"


class GapReportTests(unittest.TestCase):
    def test_archived_evidence_produces_three_reports_and_a_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(
                [sys.executable, "-B", "module3-reporting/generate_report.py", "--output-dir", directory],
                cwd=ROOT,
                check=True,
                capture_output=True,
            )
            output = Path(directory)
            expected = (
                ("rootkit_process_hiding.docx", "Rootkit (T1014)", "PARTIAL", "chkproc"),
                ("rootkit_module_hiding.docx", "Rootkit (T1014)", "MISSED", "hide_module ABSENT"),
                ("http_beaconing.docx", "Application Layer Protocol: Web Protocols (T1071.001)", "DETECTED", "beacon_pcap_run.pcap"),
            )
            for name, technique, status, evidence in expected:
                with self.subTest(name=name):
                    text = "\n".join(p.text for p in Document(output / name).paragraphs)
                    for value in (
                        technique, status, evidence, "Detection status", "Supporting evidence",
                        "Business impact", "Remediation", "https://attack.mitre.org/techniques/",
                    ):
                        self.assertIn(value, text)
            summary = Document(output / "summary.docx")
            table, tracee = summary.tables
            self.assertEqual([row.cells[2].text for row in table.rows[1:]], [item[2] for item in expected])
            self.assertEqual(
                [(row.cells[1].text, row.cells[2].text) for row in tracee.rows[1:]],
                [("out-of-box", "NOT RUN"), ("tuned", "NOT RUN")] * 2,
            )
            sources = [p.text for p in summary.paragraphs if p.style.name == "List Bullet"]
            self.assertEqual(len(sources), 4)
            self.assertTrue(all((ROOT / source).is_file() for source in sources))

    def test_a_different_capture_changes_the_timing_verdict(self):
        finding = beacon_finding(EVIDENCE / "benign_http_run.pcap")
        self.assertEqual(finding.overall_status, DetectionStatus.MISSED)

    def test_report_layout_contains_recorded_kernel_views_and_word_page_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run([sys.executable, "module3-reporting/generate_report.py", "--output-dir", directory],
                           cwd=ROOT, check=True, capture_output=True)
            document = Document(Path(directory) / "rootkit_process_hiding.docx")
            before, during, after = [row.cells[1].text for row in document.tables[0].rows[1:]]
            self.assertIn("is visible via ps", before)
            self.assertIn("Process hidden from ps", during)
            self.assertIn("terminated", after)
            self.assertIn("[eBPF cross-view]", document.tables[1].rows[1].cells[1].text)
            self.assertIn("w:tblHeader", document.tables[0].rows[0]._tr.xml)
            self.assertIn('w:instr="PAGE"', document.sections[0].footer.paragraphs[0]._p.xml)

    def test_mismatched_capture_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "counts differ"):
            beacon_finding(EVIDENCE / "beacon_pcap_checkins.csv", EVIDENCE / "benign_http_run.pcap")

    def test_unrelated_module_telemetry_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            ground_truth = Path(directory) / "unrelated.log"
            ground_truth.write_text("[GROUND TRUTH] module load: pid=1 comm=insmod ts=2\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "same-run module load"):
                rootkit_findings(EVIDENCE / "full_demo_transcript.log", ground_truth)
