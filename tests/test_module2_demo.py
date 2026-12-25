import contextlib
import io
import json
import runpy
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from docx import Document

from demo import run_module2_demo as demo
from detection.beacon_detector import pcap_check_ins
from detection.correlation.network_controls import trial_result
from detection.detection_result import DetectionStatus, EvidenceOrigin


class Module2DemoTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_ten_stages_and_nine_pauses_with_missing_controls(self):
        output = self.root / "walkthrough"
        with (
            patch.object(demo.shutil, "which", return_value=None),
            patch("builtins.input", return_value="") as answer,
            contextlib.redirect_stdout(io.StringIO()) as screen,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(demo.main([str(output), "--reports", "--observe"]), 0)
        self.assertEqual(answer.call_count, 9)
        text = screen.getvalue()
        positions = [text.index(f"STEP {number} of 10") for number in range(1, 11)]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("Suricata is unavailable on PATH", text)
        self.assertIn("Zeek is unavailable on PATH", text)
        events = json.loads((output / "observer.json").read_text(encoding="utf-8"))
        self.assertEqual(events[0]["data"]["mode"], "archived")
        self.assertEqual([event["data"]["key"] for event in events if event["kind"] == "next"],
                         ["sources", "collect", "suricata", "zeek", "timing", "control", "compare", "limits", "save"])
        self.assertEqual([event["data"]["reconciliation"] for event in events if event["kind"] == "evidence"],
                         ["matched", "matched"])
        beacon = next(event["data"] for event in events if event["kind"] == "evidence")
        stamps = [datetime.fromtimestamp(stamp, timezone.utc).isoformat()
                  for _, stamp in pcap_check_ins(demo.archive_paths("beacon")[0])]
        self.assertEqual(beacon["request_times"], stamps)
        self.assertEqual(beacon["pcap"], len(stamps))
        self.assertGreaterEqual(events[-1]["data"]["elapsed_seconds"], 0)
        matrix = json.loads((output / "analysis/network-controls/comparison.json").read_text())
        self.assertEqual(len(matrix), 6)
        self.assertEqual([r["status"] for r in matrix if r["source"] != "beacon_detector"], ["not run"] * 4)
        reports = output / "report/reports"
        self.assertEqual(len(list(reports.glob("*.docx"))), 4)
        self.assertIn("NOT RUN", " ".join(
            cell.text for row in Document(reports / "http_beaconing.docx").tables[-1].rows for cell in row.cells
        ))

    def test_live_walkthrough_labels_both_workloads_benign_and_skips_reports(self):
        output = self.root / "live"

        def capture(directory, name, *, health_checks):
            pcap, listener = demo.archive_paths("beacon" if health_checks else "benign")
            return demo.Sample(name, "benign", "live", pcap, listener)

        with (
            patch.object(demo.shutil, "which", return_value=None),
            patch.object(demo, "collect_live", side_effect=capture) as collect,
            patch("builtins.input", side_effect=AssertionError("no-pause mode must not read input")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(demo.main([str(output), "--mode", "live", "--no-pause"]), 0)
        self.assertEqual([call.kwargs["health_checks"] for call in collect.call_args_list], [True, False])
        matrix = json.loads((output / "analysis/network-controls/comparison.json").read_text())
        self.assertEqual({row["evidence_origin"] for row in matrix}, {"live"})
        self.assertEqual({row["raw_output"]["label"] for row in matrix}, {"benign"})
        self.assertEqual({row["raw_output"]["sample"] for row in matrix}, {"health-checks", "irregular-http"})
        self.assertFalse((output / "report").exists())

    def test_failed_sample_has_no_successful_reconciliation_event(self):
        pcap, listener = demo.archive_paths("benign")
        sample = demo.Sample("control", "benign", "live", pcap, listener, error="Capture validation failed.")
        events = []
        with contextlib.redirect_stdout(io.StringIO()):
            demo.show_evidence(sample, lambda kind, data: events.append((kind, data)))
        self.assertEqual(events[0][1]["reconciliation"], "inconclusive")
        self.assertEqual(events[0][1]["listener"], events[0][1]["pcap"])

    def test_matrix_distinguishes_verified_visibility_from_unknown_detection(self):
        result = {"source": "zeek", "evidence_origin": "live", "status": "inconclusive",
                  "raw_output": {"label": "benign", "sample": "health-checks", "collection": "complete",
                                 "exit_code": 0, "collection_valid": True, "visible_http": 13,
                                 "expected_http": 13, "raw_alerts": 0, "attributed": [], "control": None}}
        with contextlib.redirect_stdout(io.StringIO()) as screen:
            demo.show_matrix([result])
        columns = [part.strip() for part in screen.getvalue().splitlines()[-1].split("|")]
        self.assertEqual(columns[2:4], ["complete (exit 0)", "verified"])
        self.assertEqual(columns[5:8], ["13/13", "0/0", "INCONCLUSIVE"])
        module = runpy.run_path(str(demo.ROOT / "module3-reporting" / "generate_report.py"))
        document = Document()
        result["notes"] = "Applicability is unverified."
        module["network_control_section"](document, [result])
        cells = [cell.text for cell in document.tables[0].rows[-1].cells]
        self.assertIn("complete (exit 0); evidence verified", cells[0])
        self.assertEqual(cells[1:4], ["13/13", "0 attributed / 0 logged", "INCONCLUSIVE"])

    def test_offline_suricata_command_and_observed_signal(self):
        configuration = self.root / "suricata.yaml"
        configuration.write_text("fixture", encoding="utf-8")
        rules = self.root / "rules.rules"
        rules.write_text("fixture", encoding="utf-8")
        info = dict(version="fixture", binary="fixture-suricata", reason=None, configuration=configuration, rules=rules,
                    profile_hashes={"configuration_sha256": "fixture-config", "rules_sha256": "fixture-rules"})
        review = {"suricata": dict(version="fixture", **info["profile_hashes"], capability="configured",
                                  coverage_note="Synthetic test scope.", signals={"100001": "beacon"})}

        def execute(command, *, cwd, **kwargs):
            self.assertEqual(command[command.index("-r") + 1], "capture.pcap")
            self.assertNotIn("-i", command)
            self.assertEqual(command[command.index("-k") + 1], "all")
            self.assertIn("unix-command.enabled=no", command)
            self.assertIn("detect.sgh-mpm-caching=no", command)
            self.assertEqual(kwargs["timeout"], 210)
            kwargs["stdout"].write(b"Fixture engine diagnostic.\n")
            rows = []
            for i, ((src, sport, dst, dport), stamp) in enumerate(pcap_check_ins(cwd / "capture.pcap"), 1):
                fields = dict(flow_id=i, src_ip=src, src_port=sport, dest_ip=dst, dest_port=dport, proto="TCP",
                              timestamp=datetime.fromtimestamp(stamp, timezone.utc).isoformat())
                rows.append(dict(fields, event_type="http", http={"http_method": "POST", "url": "/check-in"}))
                if i == 1:
                    rows.append(dict(fields, event_type="alert", alert={"signature_id": 100001}))
            (cwd / "eve.json").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            return subprocess.CompletedProcess(command, 0)

        with patch.object(demo.subprocess, "run", side_effect=execute):
            path = demo.capture_trial(self.root, "suricata", "beacon", info, review, timeout=210)
        result, _ = trial_result("suricata", path, EvidenceOrigin.SYNTHETIC)
        self.assertEqual(result.raw_output["visible_http"], 19)
        self.assertEqual(result.raw_output["logged_signals"], {"100001": 1})
        self.assertIs(result.status, DetectionStatus.DETECTED)
        events = []
        with contextlib.redirect_stdout(io.StringIO()) as display:
            demo.show_trial("suricata", path, lambda kind, data: events.append((kind, data)))
        self.assertIn('"event_type": "alert"', display.getvalue())
        self.assertEqual(events[0][0], "tool")
        self.assertGreaterEqual(events[0][1]["elapsed_seconds"], 0)
        self.assertEqual(events[0][1]["excerpts"]["diagnostics"], "Fixture engine diagnostic.")
        info["profile_hashes"]["rules_sha256"] = "changed"
        self.assertEqual(demo.reviewed_scope("suricata", info, review)["capability"], "unknown")

    def test_failed_zeek_replay_records_inconclusive_with_offline_arguments(self):
        configuration = self.root / "zeek-profile.txt"
        configuration.write_text("fixture", encoding="utf-8")
        info = dict(version="fixture", binary="fixture-zeek", reason=None, configuration=configuration,
                    profile_hashes={"binary_sha256": "fixture"})
        with patch.object(demo.subprocess, "run", side_effect=subprocess.TimeoutExpired("fixture-zeek", 60)) as execute:
            path = demo.capture_trial(self.root, "zeek", "benign", info, {})
        self.assertEqual(execute.call_args.args[0], ["fixture-zeek", "-r", "capture.pcap", "LogAscii::use_json=T"])
        self.assertFalse((path.parent / "notice.log").exists())
        result, _ = trial_result("zeek", path, EvidenceOrigin.SYNTHETIC)
        self.assertIs(result.status, DetectionStatus.INCONCLUSIVE)
        self.assertIn("timed out", result.notes)
