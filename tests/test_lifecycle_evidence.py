import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from docx import Document

from demo.dashboard import imported_kernel
from detection.correlation.lifecycle_evidence import import_journal
from detection.detection_result import DetectionResult, DetectionStatus, EvidenceOrigin, ObservationStatus
from detection.run_manifest import Run
from ebpf import lifecycle_monitor

ROOT = Path(__file__).resolve().parent.parent
NS = 1_000_000
START = {
    "event": "trial_start", "kernel": "test-fixture", "sample_ms": 10, "module_grace_ms": 20,
    "module_calibration": {"source": "provisional", "provenance": "synthetic calibration data"},
}
READY = {"event": "trial_ready", "ts_ns": NS}
END = {"event": "trial_end", "error": None, "status": "telemetry-valid", "perf_lost": 0, "bpf_failures": 0}
FORK = {"event": "process_fork", "pid": 41, "start_ns": 7, "ts_ns": 2 * NS}
PROCESS = {
    "event": "hidden_process_candidate", "pid": 41, "start_ns": 7, "fork_ns": 2 * NS,
    "ts_ns": 24 * NS, "previous_missing_ns": 14 * NS, "elapsed_ns": 22 * NS,
}
LOAD = {"event": "module_load", "module": "fixture_module", "ts_ns": 3 * NS}
MODULE = {
    "event": "hidden_module_candidate", "module": "fixture_module", "load_ns": 3 * NS,
    "ts_ns": 35 * NS, "elapsed_ns": 32 * NS, "missing_from": ["/proc/modules"],
}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class LifecycleEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.journal = self.root / "trial.jsonl"
        self.review = self.root / "review.json"
        self.independent = self.root / "independent.txt"

    def write(self, events=(), *, start=START, end=END):
        rows = (start, READY, *events, *((end,) if end else ()))
        self.journal.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def corroborate(self, observation=None, **overrides):
        self.independent.write_text("Synthetic reviewed observation for the regression fixture.", encoding="utf-8")
        row = {
            "kind": "process", "pid": 41, "start_ns": 7, "from_ns": 22 * NS, "through_ns": 25 * NS,
            "independently_alive": True, "absent_from_inventory": True, "missing_from": ["/proc"],
            "note": "Reviewed independent synthetic observation",
        }
        bundle = {
            "journal_sha256": sha256(self.journal), "evidence_path": self.independent.name,
            "evidence_sha256": sha256(self.independent), "observations": [dict(row, **(observation or {}))],
        }
        self.review.write_text(json.dumps(dict(bundle, **overrides)), encoding="utf-8")

    def test_clean_benign_journal_has_no_specimen_finding(self):
        self.write([FORK, dict(FORK, event="process_exec", ts_ns=3 * NS),
                    dict(FORK, event="process_exit", ts_ns=4 * NS)])
        trial = import_journal(self.journal)
        self.assertTrue(trial.telemetry_valid)
        self.assertEqual(trial.findings, [])
        self.assertEqual(trial.journal_sha256, sha256(self.journal))

    def test_dashboard_import_preserves_candidate_scope_and_checks_artifacts(self):
        self.write([FORK, LOAD, PROCESS, MODULE])
        self.corroborate()
        run = Run(self.root / "analyze", "analyze")
        run.data["configuration"]["lifecycle_origin"] = "synthetic"
        journal = run.copy("lifecycle", self.journal, "lifecycle/journal.jsonl")
        run.copy("corroboration", self.review, "lifecycle/review.json")
        run.copy("corroboration-evidence", self.independent, "lifecycle/independent.txt")
        run.finish()
        evidence = imported_kernel(run.root)
        self.assertEqual(evidence["origin"], "synthetic")
        process, = evidence["findings"]["process"]
        module, = evidence["findings"]["module"]
        self.assertEqual(process["observation"], "confirmed")
        self.assertEqual(process["raw_output"]["ts_ns"], str(PROCESS["ts_ns"]))
        self.assertEqual(module["observation"], "candidate")
        journal.write_text("tampered", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            imported_kernel(run.root)

    def test_candidates_and_corroboration_use_common_result_model(self):
        self.write([FORK, LOAD, PROCESS, MODULE])
        expected_bytes = self.journal.read_bytes()
        self.corroborate()
        result = import_journal(self.journal, EvidenceOrigin.SYNTHETIC, self.review)
        self.assertTrue(result.telemetry_valid)
        self.assertIsNone(result.corroboration_issue)
        self.assertEqual(result.header["module_calibration"]["source"], "provisional")
        process, = result.for_kind("process")
        module, = result.for_kind("module")
        self.assertIs(process.status, DetectionStatus.DETECTED)
        self.assertIs(process.observation, ObservationStatus.CONFIRMED)
        self.assertIs(module.status, DetectionStatus.INCONCLUSIVE)
        self.assertIs(module.observation, ObservationStatus.CANDIDATE)
        restored = DetectionResult.from_dict(process.to_dict())
        self.assertEqual(restored, process)
        legacy = process.to_dict()
        del legacy["observation"], legacy["evidence_origin"]
        self.assertEqual(DetectionResult.from_dict(legacy).to_dict(), legacy)
        self.assertEqual(self.journal.read_bytes(), expected_bytes)

    def test_module_review_matches_generation_inventory_and_window(self):
        self.write([LOAD, MODULE])
        row = {
            "kind": "module", "module": "fixture_module", "load_ns": 3 * NS,
            "from_ns": 34 * NS, "through_ns": 36 * NS, "independently_alive": True,
            "absent_from_inventory": True, "missing_from": ["/proc/modules"],
            "note": "Reviewed synthetic module evidence",
        }
        for changes, expected in (
            ({}, ObservationStatus.CONFIRMED),
            ({"load_ns": 4 * NS}, ObservationStatus.CANDIDATE),
            ({"missing_from": ["/sys/module"]}, ObservationStatus.CANDIDATE),
        ):
            with self.subTest(changes=changes):
                self.corroborate(observations=[dict(row, **changes)])
                trial = import_journal(self.journal, corroboration=self.review)
                self.assertIs(trial.findings[0].observation, expected)

    def test_wrong_trial_generation_window_or_evidence_cannot_confirm(self):
        self.write([FORK, PROCESS])
        for observation, bundle in (
            ({}, {"journal_sha256": "wrong"}),
            ({"start_ns": 8}, {}),
            ({"through_ns": 23 * NS}, {}),
            ({"independently_alive": False}, {}),
            ({}, {"evidence_sha256": "wrong"}),
            ({}, {"evidence_path": "../independent.txt"}),
            ({}, {"evidence_path": self.journal.name, "evidence_sha256": sha256(self.journal)}),
        ):
            with self.subTest(observation=observation, bundle=bundle):
                self.corroborate(observation, **bundle)
                trial = import_journal(self.journal, corroboration=self.review)
                self.assertTrue(trial.telemetry_valid)
                self.assertTrue(trial.corroboration_issue)
                self.assertIs(trial.findings[0].observation, ObservationStatus.CANDIDATE)

    def test_loss_incomplete_and_corrupt_trials_do_not_confirm(self):
        for terminal in (
            dict(END, perf_lost=2), dict(END, bpf_failures=1), dict(END, bpf_failures=False),
            dict(END, ts_ns=20 * NS), None,
        ):
            with self.subTest(terminal=terminal):
                self.write([FORK, PROCESS], end=terminal)
                self.corroborate()
                trial = import_journal(self.journal, corroboration=self.review)
                self.assertFalse(trial.telemetry_valid)
                self.assertTrue(trial.corroboration_issue)
                self.assertIs(trial.findings[0].observation, ObservationStatus.CANDIDATE)
        for suffix in (b'{"event":"trial_end"}', b'{bad}\n', b'{"event":"x","event":"y"}\n'):
            self.write([FORK, PROCESS], end=None)
            with self.journal.open("ab") as stream:
                stream.write(suffix)
            self.assertFalse(import_journal(self.journal).telemetry_valid)

    def test_duplicate_frames_and_missing_readiness_are_invalid(self):
        for rows in [(START, READY, READY, END), (START, FORK, END), (START, READY, END, END)]:
            with self.subTest(rows=rows):
                self.journal.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
                self.assertFalse(import_journal(self.journal).telemetry_valid)

    def test_candidate_cannot_use_retired_or_reused_generation(self):
        for events in (
            [FORK, PROCESS, dict(FORK, event="process_exit", ts_ns=23 * NS)],
            [FORK, dict(FORK, start_ns=8, ts_ns=23 * NS), PROCESS],
            [LOAD, MODULE, dict(LOAD, event="module_free", ts_ns=30 * NS)],
            [LOAD, dict(LOAD, ts_ns=30 * NS), MODULE],
            [LOAD, dict(MODULE, ts_ns=15 * NS, elapsed_ns=12 * NS)],
        ):
            with self.subTest(events=events):
                self.write(events)
                trial = import_journal(self.journal)
                self.assertFalse(trial.telemetry_valid)
                self.assertEqual(trial.findings, [])

    def test_calibration_provenance_comes_from_the_selected_setting(self):
        path = self.root / "calibration.json"
        metadata = {}
        with self.assertWarnsRegex(UserWarning, "using default"):
            self.assertEqual(lifecycle_monitor.load_grace_ms(path, 250, metadata), 2000)
        self.assertEqual(metadata, {"source": "fallback"})
        entry = {"grace_ms": 450, "sample_ms": 250, "provenance": "training trial", "provisional": True}
        path.write_text(json.dumps({"module": entry}), encoding="utf-8")
        metadata = {}
        with self.assertWarnsRegex(UserWarning, "using provisional"):
            self.assertEqual(lifecycle_monitor.load_grace_ms(path, 250, metadata), 450)
        self.assertEqual(metadata, {"source": "provisional", "provenance": "training trial", "provisional": True})

    def test_monitor_records_effective_override_even_when_attachment_fails(self):
        def unavailable(**kwargs):
            raise RuntimeError("synthetic initialization failure")

        args = ["lifecycle_monitor.py", str(self.journal), "--module-grace-ms", "80"]
        with patch.object(sys, "argv", args), patch.dict(sys.modules, {"bcc": SimpleNamespace(BPF=unavailable)}):
            with self.assertRaises(SystemExit) as error:
                lifecycle_monitor.main()
        self.assertEqual(error.exception.code, 1)
        trial = import_journal(self.journal, EvidenceOrigin.SYNTHETIC)
        self.assertFalse(trial.telemetry_valid)
        self.assertIn("synthetic initialization failure", trial.telemetry_issue)
        self.assertEqual(trial.header["module_grace_ms"], 80)
        self.assertEqual(trial.header["module_calibration"], {"source": "explicit"})

    def test_word_section_keeps_supplied_results_separate_from_archived_verdicts(self):
        self.write([FORK, LOAD, PROCESS, MODULE])
        self.corroborate()
        output = self.root / "reports"
        subprocess.run(
            [sys.executable, "module3-reporting/generate_report.py", "--output-dir", str(output),
             "--lifecycle-journal", str(self.journal), "--lifecycle-origin", "synthetic",
             "--lifecycle-corroboration", str(self.review)],
            cwd=ROOT, check=True, capture_output=True,
        )
        summary = Document(output / "summary.docx")
        self.assertEqual([row.cells[2].text for row in summary.tables[0].rows[1:]],
                         ["PARTIAL", "MISSED", "DETECTED"])
        for filename, expected in (
            ("summary.docx", ("SYNTHETIC", "provisional", "Confirmed by reviewed corroboration", "Suspicious candidate")),
            ("rootkit_process_hiding.docx", ("SYNTHETIC", "Confirmed by reviewed corroboration", "PARTIAL")),
            ("rootkit_module_hiding.docx", ("SYNTHETIC", "Suspicious candidate", "MISSED")),
        ):
            text = "\n".join(paragraph.text for paragraph in Document(output / filename).paragraphs)
            for phrase in expected:
                self.assertIn(phrase, text)
        self.assertNotIn("Imported lifecycle observations", "\n".join(
            p.text for p in Document(output / "http_beaconing.docx").paragraphs
        ))

    def test_invalid_legacy_import_is_labelled_and_never_confirms_in_word(self):
        old_header = {key: value for key, value in START.items() if key != "module_calibration"}
        self.write([FORK, PROCESS], start=old_header, end=dict(END, perf_lost=2))
        self.corroborate()
        output = self.root / "reports"
        subprocess.run(
            [sys.executable, "module3-reporting/generate_report.py", "--output-dir", str(output),
             "--lifecycle-journal", str(self.journal), "--lifecycle-origin", "archived",
             "--lifecycle-corroboration", str(self.review)],
            cwd=ROOT, check=True, capture_output=True,
        )
        text = "\n".join(p.text for p in Document(output / "rootkit_process_hiding.docx").paragraphs)
        for phrase in ("ARCHIVED", "Telemetry INCONCLUSIVE", "perf_lost=2",
                       "Calibration source — unrecorded", "Suspicious candidate"):
            self.assertIn(phrase, text)
        self.assertNotIn("Confirmed by reviewed corroboration", text)
