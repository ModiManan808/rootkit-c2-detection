import contextlib
import io
import json
import platform
import shutil
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from docx import Document

from detection import experiment
from detection.beacon_detector import pcap_check_ins
from detection.correlation.network_controls import comparison, trial_result
from detection.detection_result import DetectionStatus as Status, EvidenceOrigin
from detection.run_manifest import fingerprint, verified_run

ARCHIVE = experiment.ARCHIVE
SAMPLES = {"beacon": "beacon_pcap", "benign": "benign_http"}


class NetworkControlsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def fixture(self, tool="suricata", label="beacon", signal=None, *, wrong_flow=False, wrong_tx=False,
                wrong_time=False, partial_visibility=False, listener="matching", **overrides):
        folder = Path(tempfile.mkdtemp(dir=self.root))
        sample = SAMPLES[label]
        source = ARCHIVE / f"{sample}_run.pcap"
        capture = Path(shutil.copyfile(source, folder / "capture.pcap"))
        config = folder / "profile.txt"
        config.write_text("Synthetic fixture profile. No external engine was run.", encoding="utf-8")
        files = {"capture": capture, "configuration": config}
        if listener:
            name = sample if listener == "matching" else SAMPLES["benign" if label == "beacon" else "beacon"]
            files["listener"] = Path(shutil.copyfile(ARCHIVE / f"{name}_checkins.csv", folder / "checkins.csv"))
        observations = list(pcap_check_ins(capture))
        if partial_visibility:
            observations.pop()
        present = []
        flows = []
        alerts = []
        for i, ((src, sport, dst, dport), stamp) in enumerate(observations, 1):
            if tool == "suricata":
                base = {"src_ip": src, "src_port": sport, "dest_ip": dst, "dest_port": dport, "proto": "TCP",
                        "timestamp": datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                        "flow_id": i}
                flows.append(dict(base, event_type="flow"))
                present.append(dict(base, event_type="http", tx_id=0, http={"http_method": "POST", "url": "/check-in"}))
                if i == 1 and signal:
                    alerts.append(dict(base, event_type="alert", flow_id=9999 if wrong_flow else i, tx_id=8 if wrong_tx else 0,
                                       alert={"signature_id": int(signal)}))
            else:
                base = {"id.orig_h": src, "id.orig_p": sport, "id.resp_h": dst, "id.resp_p": dport,
                        "ts": stamp, "uid": f"C{i}"}
                flows.append(dict(base, proto="tcp"))
                present.append(dict(base, method="POST", uri="/check-in"))
                if i == 1 and signal:
                    alerts.append({"uid": "wrong" if wrong_flow else f"C{i}", "note": signal,
                                   "ts": stamp - 9 if wrong_time else stamp})
        logs = {"eve": [*alerts, *flows, *present]} if tool == "suricata" else {
            "conn": flows, "http": present, "notice": alerts,
        }
        for key, rows in logs.items():
            file = folder / f"{key}.log"
            file.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            files[key] = file
        signals = {"100001": "beacon", "100002": "related"} if tool == "suricata" else {
            "Fixture::Beacon": "beacon", "Fixture::Related": "related",
        }
        manifest = folder / "trial.json"
        info = dict(schema=1, tool=tool, label=label, origin="synthetic", version="fixture",
                    collection="complete", exit_code=0, capability="configured", signals=signals,
                    coverage_note="Synthetic attribution exercise.",
                    files={key: {"file": file.name, "sha256": fingerprint(file)} for key, file in files.items()})
        manifest.write_text(json.dumps(dict(info, **overrides)), encoding="utf-8")
        return manifest

    def result(self, tool="suricata", **kwargs):
        return trial_result(tool, self.fixture(tool, **kwargs), EvidenceOrigin.SYNTHETIC)[0]

    def test_suricata_full_visibility_is_separate_from_detection(self):
        result = self.result()
        self.assertEqual(result.status, Status.MISSED)
        self.assertEqual(result.raw_output["visible_http"], 19)
        self.assertEqual(result.raw_output["visible_flows"], 19)
        self.assertEqual(result.raw_output["attributed"], [])
        result = self.result(signal="100001")
        self.assertEqual(result.status, Status.DETECTED)
        self.assertEqual(result.raw_output["attributed"][0]["line"], "eve.log:1")
        self.assertEqual(result.evidence_origin, EvidenceOrigin.SYNTHETIC)

    def test_suricata_alert_requires_matching_flow_and_transaction(self):
        for options in ({"wrong_flow": True}, {"wrong_tx": True}):
            with self.subTest(options=options):
                result = self.result(signal="100001", **options)
                self.assertEqual(result.status, Status.INCONCLUSIVE)
                self.assertEqual(result.raw_output["unattributed_reviewed_alerts"], 1)
                self.assertEqual(result.raw_output["attributed"], [])

    def test_zeek_uid_notice_credit_and_benign_false_positive(self):
        result = self.result("zeek", label="benign", signal="Fixture::Beacon")
        self.assertEqual(result.status, Status.DETECTED)
        self.assertEqual(result.raw_output["control"], "false positive")
        self.assertEqual(result.raw_output["visible_http"], 13)
        row = self.result("zeek", signal="Fixture::Related")
        self.assertEqual(row.status, Status.PARTIAL)
        row = self.result("zeek", signal="Fixture::Beacon", wrong_time=True)
        self.assertEqual(row.status, Status.INCONCLUSIVE)

    def test_benign_silence_is_expected_negative_and_unconfigured_scope_is_not_applicable(self):
        result = self.result("zeek", label="benign")
        self.assertIs(result.status, Status.NOT_APPLICABLE)
        self.assertEqual(result.raw_output["control"], "expected negative")
        unconfigured = self.result(capability="not-configured", signals={})
        self.assertIs(unconfigured.status, Status.NOT_APPLICABLE)
        self.assertEqual(unconfigured.raw_output["visible_http"], 19)
        self.assertIs(self.result(capability="unknown", signals={}).status, Status.INCONCLUSIVE)
        unavailable = self.result(collection="not-run", exit_code=None, reason="Fixture skipped")
        self.assertIs(unavailable.status, Status.NOT_RUN)
        self.assertEqual(unavailable.notes, "Fixture skipped")

    def test_defective_collection_cannot_credit_an_alert(self):
        for options in ({"exit_code": 2}, {"collection": "incomplete"}, {"partial_visibility": True},
                        {"listener": "mismatch"}):
            with self.subTest(options=options):
                result = self.result(signal="100001", **options)
                self.assertIs(result.status, Status.INCONCLUSIVE)
        path = self.fixture("zeek", signal="Fixture::Beacon")
        (path.parent / "notice.log").write_text("", encoding="utf-8")
        invalid, _ = trial_result("zeek", path, EvidenceOrigin.SYNTHETIC)
        self.assertIs(invalid.status, Status.INCONCLUSIVE)
        self.assertIn("SHA-256 mismatch", invalid.notes)
        self.assertEqual(invalid.raw_output["capture_sha256"], fingerprint(path.parent / "capture.pcap"))

    def test_unmapped_alert_does_not_become_beacon_attribution(self):
        result = self.result(signal="666")
        self.assertIs(result.status, Status.MISSED)
        self.assertEqual(result.raw_output["raw_alerts"], 1)
        self.assertFalse(result.raw_output["attributed"])

    def test_checksum_alert_is_a_diagnostic_and_cannot_be_reviewed_as_a_beacon(self):
        result = self.result(signal="2200074", capability="unknown", signals={})
        self.assertEqual(result.raw_output["checksum_alerts"], 1)
        self.assertEqual(result.raw_output["attributed"], [])
        result = self.result(signal="2200074", signals={"2200074": "beacon"})
        self.assertIs(result.status, Status.INCONCLUSIVE)
        self.assertIn("checksum diagnostic", result.notes)

    def test_valid_but_ineligible_packet_capture_has_no_miss(self):
        path = self.fixture(listener=None)
        capture = path.parent / "capture.pcap"
        capture.write_bytes(capture.read_bytes()[:24])  # Preserve only the classic PCAP file header.
        info = json.loads(path.read_text(encoding="utf-8"))
        info["files"]["capture"]["sha256"] = fingerprint(capture)
        path.write_text(json.dumps(info), encoding="utf-8")
        result, _ = trial_result("suricata", path, EvidenceOrigin.SYNTHETIC)
        self.assertIs(result.status, Status.NOT_APPLICABLE)
        self.assertEqual(result.raw_output["expected_http"], 0)

    def test_shared_capture_produces_only_one_research_comparator(self):
        trials = [("suricata", self.fixture()), ("zeek", self.fixture("zeek"))]
        rows = comparison(trials, 0.40, EvidenceOrigin.SYNTHETIC)
        self.assertEqual(Counter(row["source"] for row in rows),
                         {"suricata": 1, "zeek": 1, "beacon_detector": 1})
        conflict = trials[1][1]
        info = json.loads(conflict.read_text(encoding="utf-8"))
        info["label"] = "benign"
        conflict.write_text(json.dumps(info), encoding="utf-8")
        rows = comparison(trials, 0.40, EvidenceOrigin.SYNTHETIC)
        self.assertEqual([r["status"] for r in rows], ["inconclusive", "inconclusive"])

    def test_offline_import_and_word_comparison_preserve_archive_verdicts(self):
        source = self.fixture("suricata", signal="100001")
        control = self.fixture("zeek", label="benign", signal="Fixture::Beacon")
        output = self.root / "analysis"
        report = self.root / "report"
        platform.platform()  # Populate Windows platform metadata before guarding against subprocess calls.
        with (contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()),
              patch("subprocess.Popen", side_effect=AssertionError("offline import must not execute tools"))):
            self.assertEqual(experiment.main(["analyze", str(output), "--origin", "synthetic",
                                              "--suricata-trial", str(source), "--zeek-trial", str(control)]), 0)
            self.assertEqual(experiment.main(["report", str(report), "--from-run", str(output)]), 0)
        run, inputs, _ = verified_run(output)
        self.assertEqual(run["stages"]["network-controls"]["status"], "PASS")
        records = json.loads(inputs["network-controls"].read_text(encoding="utf-8"))
        self.assertIn("not run", [row["status"] for row in records])
        self.assertEqual(len(list((report / "reports").glob("*.docx"))), 4)
        for name in ("summary.docx", "http_beaconing.docx"):
            document = Document(report / "reports" / name)
            paragraphs = "\n".join(paragraph.text for paragraph in document.paragraphs)
            for phrase in ("Tool readiness", "Missing or unsupplied evidence", "Calibration provenance",
                           "The comparison table uses the captures bundled with the individual control trials."):
                self.assertIn(phrase, paragraphs)
            self.assertNotIn("Supplied timing sample (unknown)", paragraphs)
            comparison_table = document.tables[-1]
            text = " ".join(cell.text for row in comparison_table.rows for cell in row.cells)
            for phrase in ("Suricata", "Zeek", "Lab timing comparator", "false positive", "NOT RUN", "synthetic"):
                self.assertIn(phrase, text)
        summary = Document(report / "reports/summary.docx")
        self.assertEqual([row.cells[2].text for row in summary.tables[0].rows[1:]], ["PARTIAL", "MISSED", "DETECTED"])

    def test_word_figures_distinguish_partial_visibility_from_unavailable_execution(self):
        suricata = self.fixture(label="benign", partial_visibility=True)
        zeek = self.fixture("zeek", label="benign", listener=None, collection="incomplete", exit_code=2)
        source, output = self.root / "benign-study", self.root / "reports-run"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(experiment.main(["analyze", str(source), "--origin", "synthetic",
                                              "--suricata-trial", str(suricata), "--zeek-trial", str(zeek)]), 1)
            self.assertEqual(experiment.main(["report", str(output), "--from-run", str(source)]), 0)
        self.assertEqual(verified_run(source)[0]["status"], "INCONCLUSIVE")
        document = Document(output / "reports/http_beaconing.docx")
        text = "\n".join(paragraph.text for paragraph in document.paragraphs)
        self.assertIn("Listener CSV  13 / 13", text)
        self.assertIn("PCAP requests  13 / 13", text)
        self.assertIn("PCAP requests  19 / 19", text)
        self.assertIn("Suricata  12 / 13", text)
        self.assertIn("Zeek  Unavailable", text)
        self.assertNotIn("Zeek  0 / 13", text)
        self.assertIn("Evidence run benign-study", text)
        self.assertIn(verified_run(source)[2], text)
        matrix = document.tables[-1]
        self.assertEqual([matrix.rows[i].cells[3].text for i in (1, 2)], ["INCONCLUSIVE"] * 2)
