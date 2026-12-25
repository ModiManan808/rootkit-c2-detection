import contextlib
import hashlib
import io
import json
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, mock_open, patch

from docx import Document

from detection import experiment, tracee_observe
from detection.adapters.tracee_adapter import comparison_rows
from detection.run_manifest import Run, verified_run, write_json

ARCHIVE = experiment.ARCHIVE


def counters(lost=0, errors=0):
    return (f"tracee_ebpf_lostevents_total {lost}\n"
            "tracee_ebpf_write_lostevents_total 0\n"
            f"tracee_ebpf_errors_total {errors}\n").encode()


class TraceeObservationTests(unittest.TestCase):
    def test_tracee_version_subcommand_and_supported_flag_fallback(self):
        unknown = subprocess.CalledProcessError(1, ["tracee", "version"], 'unknown command "version"')
        for outputs, expected in ((["Tracee version: v0.24.1"], ["version"]),
                                  ([unknown, "tracee version 0.24.1"], ["version", "--version"])):
            with (
                self.subTest(expected=expected),
                patch.object(tracee_observe.platform, "system", return_value="Linux"),
                patch.object(tracee_observe.shutil, "which", return_value="tracee"),
                patch.object(tracee_observe.os, "geteuid", return_value=1000, create=True),
                patch.object(tracee_observe.os, "access", return_value=True),
                patch("detection.tracee_observe.Path.open", mock_open(read_data="00000001 T sample\n")),
                patch.object(tracee_observe.subprocess, "check_output", side_effect=outputs) as command,
            ):
                info, reason = tracee_observe.probe("tracee", "out-of-box")
                self.assertEqual(info["version"], "0.24.1")
                self.assertEqual([item.args[0][-1] for item in command.call_args_list], expected)
                self.assertIn("elevated privileges", reason)

    def test_tracee_version_probe_preserves_failed_command_and_rejects_unrelated_version_text(self):
        for output, reason_fragment in (
            (subprocess.CalledProcessError(1, ["tracee", "version"], "loader failed"), "loader failed"),
            ("could not load dependency 0.24.1", "Expected Tracee"),
        ):
            with (
                self.subTest(output=output),
                patch.object(tracee_observe.platform, "system", return_value="Linux"),
                patch.object(tracee_observe.shutil, "which", return_value="tracee"),
                patch.object(tracee_observe.subprocess, "check_output", side_effect=[output]) as command,
            ):
                info, reason = tracee_observe.probe("tracee", "out-of-box")
                self.assertIsNone(info["version"])
                self.assertIn(reason_fragment, reason)
                command.assert_called_once()

    def test_counter_integrity(self):
        self.assertEqual(tracee_observe.counter_delta(counters(), counters(2))["lostevents_total"], 2)
        self.assertIsNone(tracee_observe.counter_delta(counters(2), counters()))
        self.assertIsNone(tracee_observe.counter_delta(counters(), b""))
        self.assertIsNone(tracee_observe.counter_delta(counters(), counters() * 2))

    def test_live_preview_only_uses_complete_events_for_the_workload(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "events.jsonl"
            observed = {"eventName": "sched_process_exec", "hostProcessId": 55, "processName": "true",
                        "hostParentProcessId": 44, "timestamp": 1712345678901234567}
            log.write_text(json.dumps(observed), encoding="utf-8")
            self.assertIsNone(tracee_observe.live_workload(log, 55, 44))
            with log.open("a", encoding="utf-8") as stream:
                stream.write("\n" + json.dumps(dict(observed, hostParentProcessId=99)) + "\n")
            row = tracee_observe.live_workload(log, 55, 44)
            self.assertEqual(row["recorded_ns"], "1712345678901234567")
            self.assertEqual(row["type"], "sched_process_exec")
            self.assertIsNone(tracee_observe.live_workload(log, 55, 77))

    def test_unsupported_host_does_not_invoke_tracee(self):
        with patch.object(tracee_observe.platform, "system", return_value="Windows"), (
            patch.object(tracee_observe.subprocess, "check_output")
        ) as execute:
            info, reason = tracee_observe.probe("tracee", "out-of-box")
        self.assertIsNone(info["version"])
        self.assertIn("requires Linux", reason)
        execute.assert_not_called()

    def test_separate_modes_and_observed_benign_marker(self):
        for mode, event_present, end_metrics, status in (
            ("out-of-box", True, counters(), "NOT APPLICABLE"),
            ("tuned", True, counters(1), "INCONCLUSIVE"),
            ("tuned", False, counters(), "INCONCLUSIVE"),
        ):
            with tempfile.TemporaryDirectory() as directory, self.subTest(mode=mode, event=event_present):
                output = Path(directory) / mode
                tracee = Mock(pid=100, returncode=0)
                tracee.poll.return_value = None
                workload = Mock(pid=55)
                workload.wait.return_value = 0
                calls = []

                @contextlib.contextmanager
                def managed(command, **streams):
                    calls.append(command)
                    if "stdout" not in streams:
                        yield workload
                        return
                    if event_present:
                        event = {"eventName": "sched_process_exec", "hostProcessId": 55, "processName": "true",
                                 "hostParentProcessId": os.getpid()}
                        streams["stdout"].write((json.dumps(event) + "\n").encode())
                    yield tracee

                metadata = {"mode": mode, "binary": "/fixture/tracee", "version": "0.24.1",
                            "kernel": "fixture", "btf": True, "kallsyms": True}
                with (
                    patch.object(tracee_observe, "probe", return_value=(metadata, None)),
                    patch.object(tracee_observe, "managed", side_effect=managed),
                    patch.object(tracee_observe, "wait_ready", return_value=counters()),
                    patch.object(tracee_observe, "owns_listener", return_value=True),
                    patch.object(tracee_observe, "scrape", return_value=end_metrics),
                    patch.object(tracee_observe.time, "monotonic", side_effect=[0, 1, 3, 4]),
                ):
                    info = tracee_observe.collect(output, "tracee", mode, 1, 1)
                self.assertEqual(info["status"], status)
                self.assertEqual(info["elapsed"], 4)
                self.assertEqual(info["complete"], event_present)
                self.assertEqual("--events" in calls[0], mode == "tuned")
                self.assertIn("http-address=127.0.0.1:", " ".join(calls[0]))
                self.assertEqual(calls[1], ["/usr/bin/true"])
                tracee.send_signal.assert_called_once()
                self.assertEqual(json.loads((output / "trial.json").read_text())["kind"], "benign")
                rows = comparison_rows(output / "trial.json", None, strict=False)
                self.assertEqual(rows["process"][0][1], "INCONCLUSIVE")

    def test_early_exit_is_inconclusive_and_retains_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "early"
            child = Mock(pid=4, returncode=2)
            child.poll.return_value = 2
            metadata = {"mode": "out-of-box", "binary": "/fixture/tracee", "version": "0.24.1",
                        "kernel": "fixture", "btf": True, "kallsyms": True}
            with (
                patch.object(tracee_observe, "probe", return_value=(metadata, None)),
                patch.object(tracee_observe, "managed", return_value=contextlib.nullcontext(child)) as launch,
            ):
                info = tracee_observe.collect(output, "tracee", "out-of-box", 1, 1)
            launch.assert_called_once()
            self.assertEqual(info["status"], "INCONCLUSIVE")
            self.assertFalse(info["complete"])
            self.assertIsNone(info["lost_events"])
            self.assertIn("exited before readiness", info["reason"])


class ExperimentTests(unittest.TestCase):
    def test_report_preserves_benign_scanner_metadata_without_awarding_detection_credit(self):
        run = Run(self.root / "baseline", "observe")
        record = run.root / "baseline-tools/chkrootkit/status.json"
        write_json(record, {"status": "completed", "elapsed": 41.5, "reason": "Fixture scanner completed.",
                            "scope": "Host observations only. No technique-specific verdict.", "indicators": 1})
        run.register("baseline-chkrootkit", record)
        run.finish()
        output = self.root / "reports"
        self.assertEqual(self.invoke("report", output, "--from-run", run.root), 0)
        document = Document(output / "reports/summary.docx")
        text = "\n".join(paragraph.text for paragraph in document.paragraphs)
        self.assertIn("Fixture scanner completed.", text)
        self.assertIn("41.5 s", text)
        self.assertIn("No technique-specific verdict", text)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def invoke(self, mode, target, *options):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return experiment.main([mode, str(target), *map(str, options)])

    def test_benign_archives_have_provenance_manifest_and_copy(self):
        output = self.root / "network"
        csv = ARCHIVE / "benign_http_checkins.csv"
        pcap = ARCHIVE / "benign_http_run.pcap"
        with patch("builtins.input", side_effect=AssertionError("noninteractive")):
            self.assertEqual(self.invoke("network", output, "--csv", csv, "--pcap", pcap, "--label", "benign",
                                         "--demo", "--no-pause"), 0)
        data, files, manifest_sha = verified_run(output)
        self.assertEqual(len(manifest_sha), 64)
        self.assertEqual(data["mode"], "network")
        self.assertEqual(data["stages"]["network"]["status"], "MISSED")
        self.assertEqual(json.loads(files["analysis"].read_text())["network"]["control"], "expected negative")
        self.assertEqual(files["csv"].read_bytes(), csv.read_bytes())
        self.assertEqual(files["pcap"].read_bytes(), pcap.read_bytes())

    def test_mismatched_network_is_inconclusive(self):
        output = self.root / "mismatch"
        result = self.invoke("network", output, "--csv", ARCHIVE / "beacon_pcap_checkins.csv",
                             "--pcap", ARCHIVE / "benign_http_run.pcap")
        self.assertEqual(result, 1)
        manifest, _, _ = verified_run(output)
        self.assertEqual(manifest["status"], "INCONCLUSIVE")
        self.assertIn("counts differ", manifest["stages"]["network"]["detail"])

    def test_analyze_imports_scanner_and_separate_tracee_then_reports(self):
        raw = self.root / "saved.log"
        raw.write_text("Warning: fixture indicator\n", encoding="utf-8")
        trace = self.root / "events.jsonl"
        trace.write_text('{"eventName":"hidden_kernel_module","args":[{"name":"name","value":"hide_module"}]}\n',
                         encoding="utf-8")
        info = self.root / "trial.json"
        info.write_text(json.dumps(dict(kind="specimen", mode="tuned", version="0.24.1", kernel="fixture",
                                        specimen="synthetic fixture", selection="explicit", events_file=trace.name,
                                        btf=True, kallsyms=True, complete=True, lost_events=0)), encoding="utf-8")
        output = self.root / "analysis"
        platform.platform()
        with patch("subprocess.Popen", side_effect=AssertionError("analysis must be offline")):
            self.assertEqual(self.invoke("analyze", output, "--origin", "synthetic",
                                         "--chkrootkit-log", raw, "--tracee-tuned", info), 0)
        _, files, _ = verified_run(output)
        analysis = json.loads(files["analysis"].read_text())
        self.assertEqual(analysis["origin"], "synthetic")
        self.assertEqual(analysis["baseline"]["chkrootkit"]["indicators"], 1)
        self.assertEqual(analysis["baseline"]["chkrootkit"]["status"], "INCONCLUSIVE")
        self.assertEqual([row[1] for row in analysis["tracee"]["module"]], ["NOT RUN", "DETECTED"])
        report = self.root / "report"
        self.assertEqual(self.invoke("report", report, "--from-run", output), 0)
        self.assertEqual(len(list((report / "reports").glob("*.docx"))), 4)
        found = Document(report / "reports/rootkit_module_hiding.docx")
        text = "\n".join(p.text for p in found.paragraphs)
        self.assertIn("tuned — DETECTED", text)
        self.assertIn("chkrootkit saved log — INCONCLUSIVE", text)
        self.assertIn("synthetic fixture", text)
        self.assertIn("MISSED", [p.text for p in found.paragraphs])
        self.assertIn("manifest_sha256", verified_run(report)[0]["source_run"])
        files["chkrootkit"].write_text("changed", encoding="utf-8")
        rejected = self.root / "rejected"
        self.assertEqual(self.invoke("report", rejected, "--from-run", output), 1)
        self.assertFalse((rejected / "reports").exists())
        self.assertEqual(verified_run(rejected)[0]["status"], "FAILED")

    def test_report_does_not_create_a_run_inside_its_source(self):
        parent = self.root / "prior"
        output = parent / "report"
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.invoke("report", output, "--from-run", parent)
        self.assertFalse(parent.exists())

    def test_observation_is_inconclusive_on_preflight_failure(self):
        output = self.root / "observe"
        with patch.object(experiment.preflight, "check", return_value={"errors": ["fixture prerequisites"]}):
            self.assertEqual(self.invoke("observe", output), 1)
        data, files, _ = verified_run(output)
        self.assertEqual(data["stages"]["lifecycle"]["status"], "NOT RUN")
        self.assertIn("lifecycle-status", files)
        self.assertNotIn("lifecycle", files)

    def test_analyze_links_closed_lifecycle_evidence_with_frozen_calibration(self):
        journal = self.root / "captured.jsonl"
        rows = [
            {"event": "trial_start", "kernel": "synthetic", "sample_ms": 10, "module_grace_ms": 20},
            {"event": "trial_ready", "ts_ns": 10},
            {"event": "process_fork", "pid": 2, "start_ns": 3, "ts_ns": 20},
            {"event": "hidden_process_candidate", "pid": 2, "start_ns": 3, "fork_ns": 20,
             "ts_ns": 40, "previous_missing_ns": 30, "elapsed_ns": 20},
            {"event": "trial_end", "status": "telemetry-valid", "perf_lost": 0, "bpf_failures": 0, "error": None},
        ]
        journal.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
        evidence = self.root / "notes.txt"
        evidence.write_text("Synthetic independent observation", encoding="utf-8")
        review = self.root / "review.json"
        review.write_text(json.dumps({
            "journal_sha256": hashlib.sha256(journal.read_bytes()).hexdigest(),
            "evidence_path": evidence.name, "evidence_sha256": hashlib.sha256(evidence.read_bytes()).hexdigest(),
            "observations": [{"kind": "process", "pid": 2, "start_ns": 3, "from_ns": 35, "through_ns": 42,
                              "independently_alive": True, "absent_from_inventory": True,
                              "missing_from": ["/proc"], "note": "Synthetic corroboration"}],
        }), encoding="utf-8")
        config = self.root / "calibration.json"
        config.write_text('{"beacon":{"relative_stdev_cutoff":0.25,"provisional":true}}', encoding="utf-8")
        output = self.root / "lifecycle-import"
        self.assertEqual(self.invoke("analyze", output, "--origin", "synthetic", "--lifecycle-origin", "synthetic",
                                     "--lifecycle-journal", journal, "--lifecycle-corroboration", review,
                                     "--calibration", config), 0)
        data, inputs, _ = verified_run(output)
        self.assertEqual(data["configuration"]["network_cutoff"], 0.25)
        findings = json.loads(inputs["analysis"].read_text())["lifecycle"]["findings"]
        self.assertEqual([(row["status"], row["observation"]) for row in findings], [("detected", "confirmed")])
        self.assertIn("corroboration-evidence", inputs)
        config.write_text("{}", encoding="utf-8")
        self.assertIn("0.25", inputs["calibration"].read_text())

    def test_interruption_and_calibration_snapshot(self):
        interrupted = self.root / "interrupted"
        with patch.object(experiment.preflight, "check", side_effect=KeyboardInterrupt):
            self.assertEqual(self.invoke("preflight", interrupted), 130)
        self.assertEqual(verified_run(interrupted)[0]["status"], "INTERRUPTED")
        fitted = self.root / "fit"
        self.assertEqual(self.invoke("calibrate", fitted, "--provisional", "--provenance", "archived fixtures",
                                     "--benign", ARCHIVE / "benign_http_checkins.csv",
                                     "--beacon", ARCHIVE / "beacon_pcap_checkins.csv"), 0)
        entry = json.loads(verified_run(fitted)[1]["calibration"].read_text())["beacon"]
        self.assertTrue(entry["provisional"])
        self.assertIsNone(entry["held_out"])
