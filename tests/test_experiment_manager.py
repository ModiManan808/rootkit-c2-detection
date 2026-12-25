import json
import runpy
import sys
import tempfile
import time
import unittest
from contextlib import closing
from http.client import HTTPConnection
from http.server import HTTPServer, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch
from zipfile import ZipFile

from demo import dashboard, run_module2_demo, tool_readiness
from demo.experiment_manager import Experiments, readiness_view, settings
from demo.kernel_bridge import unpack


class ExperimentManagerTests(unittest.TestCase):
    def test_full_baseline_requires_its_fixed_restricted_helper_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            manager = Experiments(Path(folder), Path.cwd())
            try:
                key = manager.action({"action": "create", "mode": "kernel-baseline"})["id"]
                with self.assertRaisesRegex(ValueError, "restricted kernel helper"):
                    manager.action({"action": "start", "id": key})
                manager.kernel_helper = Path("/opt/detection-lab/demo/kernel_bridge.py")
                directory, job = manager.folder(key)
                self.assertEqual(manager.command(directory, job)[2:7],
                                 ["-m", "demo.kernel_bridge", "receive", "observe-baseline", "out-of-box"])
            finally:
                manager.close()

    def test_readiness_is_independent_of_execution_and_retains_reasons(self):
        checks = {"suricata": {"status": "READY FOR OBSERVATION"}, "zeek": {"status": "INCONCLUSIVE", "reason": "12/13"}}
        result = readiness_view(checks, "completed")
        self.assertEqual((result["execution"], result["summary"]), ("completed", "Partial readiness"))
        self.assertEqual(result["checks"]["zeek"]["reason"], "12/13")
        self.assertEqual(readiness_view({"tracee": {"status": "NOT RUN"}}, "completed")["summary"], "Inconclusive readiness")
        self.assertEqual(readiness_view(checks, "interrupted")["summary"], "Readiness unresolved")
        self.assertEqual(readiness_view({"suricata": checks["suricata"]}, "running")["summary"],
                         "Readiness not established")
        self.assertEqual(readiness_view({"suricata": checks["suricata"]}, "completed")["summary"], "All prerequisites ready")

    def test_reporting_requires_the_finalized_source_manifest_for_the_selected_run(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        manager = Experiments(Path(folder.name), Path.cwd())
        self.addCleanup(manager.close)
        key = manager.action({"action": "create", "mode": "network-archive"})["id"]
        directory, job = manager.folder(key)
        source = directory / "output/analysis"
        source.mkdir(parents=True)
        manifest = source / "manifest.json"
        manifest.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "no completed evidence manifest"):
            manager.command(directory, job, report=True)
        manifest.write_text(json.dumps({"id": "analysis", "ended_at": "2026-01-01T00:00:00+00:00"}), encoding="utf-8")
        self.assertEqual(manager.command(directory, job, report=True)[-1], str(source))
        self.assertEqual(manager.state(key)["findings_manifest"]["path"], "output/analysis/manifest.json")

    def test_closed_configuration_and_command_surface(self):
        for value in ({"endpoint": "8.8.8.8"}, {"interface": "rpcap://host"}, {"evidence_dir": ".."},
                      {"suricata_config": "/etc/suricata/../../private.yaml"}, {"port": True}, {"command": "echo"}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                settings(value)
        self.assertEqual(settings({"port": 9876})["port"], 9876)

    def test_localhost_run_uses_fixed_benign_runner_and_no_remote_arguments(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        manager = Experiments(Path(folder.name), Path.cwd())
        self.addCleanup(manager.close)
        key = manager.action({"action": "create", "mode": "network-localhost"})["id"]
        directory, job = manager.folder(key)
        for platform in ("win32", "linux"):
            with self.subTest(platform=platform), patch.object(sys, "platform", platform):
                command = manager.command(directory, job)
                self.assertEqual(command[command.index("--mode") + 1], "live")
                self.assertIn("--observe", command)
                self.assertNotIn("--source", command)
                self.assertNotIn("--automatic", command)
                self.assertEqual("--managed-capture" in command, platform == "linux")

    def test_profile_from_another_port_does_not_establish_applicability(self):
        scope = {"source": "192.168.206.130", "target": "192.168.206.129"}
        info = {"version": "fixture", "reason": None, "profile_hashes": {}}
        review = {"zeek": {"version": "fixture", "capability": "configured", "endpoints": scope}}
        selected = dict(scope, port=9876)
        self.assertEqual(run_module2_demo.reviewed_scope("zeek", info, review, selected)["capability"], "unknown")
        review["zeek"]["endpoints"] = selected
        self.assertEqual(run_module2_demo.reviewed_scope("zeek", info, review, selected)["capability"], "configured")

    def test_runner_pause_continue_isolation_and_history(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            manager = Experiments(root, Path.cwd())
            try:
                first = manager.action({"action": "create", "mode": "network-archive"})["id"]
                other = manager.action({"action": "create", "mode": "kernel-archive"})["id"]
                with patch.object(manager, "command", return_value=[
                    sys.executable, "-u", "-c", "print('LAB_PAUSE Inspect the evidence'); input(); print('continued')",
                ]):
                    manager.action({"action": "start", "id": first})
                self.wait_state(manager, first, "waiting")
                with self.assertRaises(ValueError):
                    manager.action({"action": "start", "id": other})
                with self.assertRaises(ValueError):
                    manager.action({"action": "continue", "id": other})
                manager.action({"action": "continue", "id": first})
                self.wait_state(manager, first, "completed")
                self.assertEqual(manager.state(other)["artifacts"], ["job.json"])
                self.assertIn("continued", manager.artifact(first, "runner.log").read_text())
                with self.assertRaises(ValueError):
                    manager.artifact(first, "../../settings.json")
                with patch.object(manager, "command", return_value=[
                    sys.executable, "-u", "-c", "print('fixture startup failed'); raise SystemExit(4)",
                ]):
                    manager.action({"action": "start", "id": other})
                self.wait_state(manager, other, "failed")
                self.assertEqual(manager.state(other)["selected"]["exit"], 4)
                self.assertIn("fixture startup failed", manager.artifact(other, "runner.log").read_text())
            finally:
                manager.close()
            again = Experiments(root, Path.cwd())
            try:
                self.assertEqual(again.state(first)["selected"]["state"], "completed")
            finally:
                again.close()

    def test_runner_stop_preserves_interruption(self):
        with tempfile.TemporaryDirectory() as folder:
            manager = Experiments(Path(folder), Path.cwd())
            try:
                job = manager.action({"action": "create", "mode": "network-archive"})["id"]
                with patch.object(manager, "command", return_value=[
                    sys.executable, "-u", "-c", "print('LAB_PAUSE demonstrate stop'); input()",
                ]):
                    manager.action({"action": "start", "id": job})
                self.wait_state(manager, job, "waiting")
                manager.action({"action": "stop", "id": job})
                self.wait_state(manager, job, "interrupted")
            finally:
                manager.close()

    def test_persistent_listener_provides_scoped_hashed_csv(self):
        path = Path("module2-c2-beacon/listener.py")
        main = runpy.run_path(str(path))["main"]
        holder = {}
        ready = Event()

        def bind(address, handler):
            server = holder["server"] = HTTPServer((address[0], 0), handler)
            ready.set()
            return server

        with tempfile.TemporaryDirectory() as folder:
            argv = ["listener.py", folder, "--persistent", "--allow-source", "127.0.0.1"]
            with patch.dict(main.__globals__, {"lab_pair": lambda *args: args[:2], "HTTPServer": bind}), patch.object(sys, "argv", argv):
                thread = Thread(target=main, daemon=True)
                thread.start()
                self.assertTrue(ready.wait(3))
                server = holder["server"]
                try:
                    address = dict(target="127.0.0.1", source="127.0.0.1", port=server.server_port)
                    run = "a" * 32
                    self.assertIsNone(run_module2_demo.listener_evidence(address))
                    client = HTTPConnection(address["target"], address["port"], timeout=3)
                    try:
                        client.request("POST", "/check-in", b'{"event":"check-in"}', {
                            "Content-Type": "application/json", "X-Lab-Run": run, "X-Lab-Workload": "health-checks",
                        })
                        with client.getresponse() as response:
                            self.assertEqual(response.status, 204)
                    finally:
                        client.close()
                    content, provenance = run_module2_demo.listener_evidence(address, run, "health-checks")
                    self.assertEqual(content.decode().splitlines()[0], "timestamp,source")
                    self.assertEqual(len(provenance["sha256"]), 64)
                    with self.assertRaises(ValueError):
                        run_module2_demo.listener_evidence(address, run, "irregular-http")
                finally:
                    server.shutdown()
                    thread.join(5)

    def test_readiness_does_not_credit_unavailable_tools(self):
        from argparse import Namespace
        with tempfile.TemporaryDirectory() as folder, patch("demo.tool_readiness.shutil.which", return_value=None):
            result = tool_readiness.run(Path(folder) / "readiness", Namespace(review=None, source=None))
            self.assertEqual({item["status"] for item in result.values()}, {"NOT RUN"})

    def test_kernel_helper_bundle_cannot_write_outside_run(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "evidence.zip"
            with ZipFile(archive, "w") as bundle:
                bundle.writestr("lifecycle/../../outside.json", "{}")
            with self.assertRaises(ValueError):
                unpack(archive, root / "output")
            self.assertFalse((root / "output").exists())
            with ZipFile(archive, "w") as bundle:
                bundle.writestr("lifecycle/status.json", '{"status":"not-run"}')
            unpack(archive, root / "output")
            self.assertTrue((root / "output/lifecycle/status.json").is_file())

    def test_kernel_bridge_rejection_becomes_the_selected_run_diagnostic(self):
        command = [sys.executable, "-u", "-c",
                   "from unittest.mock import patch; from demo import kernel_bridge as b; "
                   "p = patch.object(b, 'received', side_effect=ValueError('fixture helper returned no evidence')); "
                   "p.start(); b.sys.platform = 'linux'; raise SystemExit(b.main())",
                   "receive", "observe", "none", "--helper", "fixture.py", "--output", "unused"]
        with tempfile.TemporaryDirectory() as folder:
            manager = Experiments(Path(folder), Path.cwd())
            try:
                job = manager.action({"action": "create", "mode": "kernel-observe"})["id"]
                with patch.object(manager, "command", return_value=command):
                    manager.action({"action": "start", "id": job})
                    self.wait_state(manager, job, "failed")
                self.assertEqual(manager.state(job)["selected"]["detail"], "fixture helper returned no evidence")
                self.assertIn("fixture helper returned no evidence", manager.artifact(job, "runner.log").read_text())
            finally:
                manager.close()

    def test_tracee_progress_is_available_before_exit_and_scoped_to_the_run(self):
        with tempfile.TemporaryDirectory() as folder:
            manager = Experiments(Path(folder), Path.cwd())
            try:
                job = manager.action({"action": "create", "mode": "kernel-observe"})["id"]
                other = manager.action({"action": "create", "mode": "kernel-observe"})["id"]
                script = ("print('LAB_TRACEE_PROGRESS {\"phase\":\"Collector ready\"}'); "
                          "print('LAB_TRACEE_PROGRESS {unfinished'); print('LAB_PAUSE fixture'); input()")
                with patch.object(manager, "command", return_value=[sys.executable, "-u", "-c", script]):
                    manager.action({"action": "start", "id": job})
                    self.wait_state(manager, job, "waiting")
                    self.assertEqual(manager.state(job)["tracee_progress"]["phase"], "Collector ready")
                    self.assertNotIn("tracee_progress", manager.state(other))
                    manager.action({"action": "continue", "id": job})
                    self.wait_state(manager, job, "completed")
            finally:
                manager.close()

    def test_management_post_requires_same_origin_and_session_token(self):
        with tempfile.TemporaryDirectory() as folder:
            manager = Experiments(Path(folder), Path.cwd())
            with ThreadingHTTPServer(("127.0.0.1", 0), dashboard.handler_for(Path(folder), {}, manager)) as server:
                thread = Thread(target=server.serve_forever)
                thread.start()
                try:
                    port = server.server_port
                    for origin, token, expected in (
                        ("http://example.test", manager.token, 403),
                        (f"http://127.0.0.1:{port}", "wrong", 403),
                        (f"http://127.0.0.1:{port}", manager.token, 200),
                    ):
                        with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
                            client.request("POST", "/action", json.dumps({"action": "create", "mode": "network-archive"}),
                                           {"Content-Type": "application/json", "Origin": origin, "X-Lab-Token": token})
                            with client.getresponse() as response:
                                self.assertEqual(response.status, expected)
                                response.read()
                    self.assertEqual(len(manager.state()["jobs"]), 1)
                finally:
                    server.shutdown()
                    thread.join(5)
                    manager.close()

    def wait_state(self, manager, key, expected):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            actual = manager.state(key)["selected"]["state"]
            if actual == expected:
                return
            time.sleep(.05)
        self.fail(f"Expected {expected}, last state was {actual}")
