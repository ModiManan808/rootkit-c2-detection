import contextlib
import io
import json
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ebpf import preflight, run_lifecycle as runner


def write_rows(path, *rows, mode="w"):
    with path.open(mode, encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row) + "\n")


END = {"event": "trial_end", "status": "telemetry-valid", "error": None,
       "perf_lost": 0, "bpf_failures": 0}


class PreflightTests(unittest.TestCase):
    def test_unsupported_host_never_probes_bcc(self):
        with patch.object(preflight.platform, "system", return_value="Windows"), (
            patch.object(preflight.subprocess, "run")
        ) as probe:
            result = preflight.check()
        self.assertIn("Ubuntu VM", result["errors"][0])
        probe.assert_not_called()

    def test_ubuntu_checks_tracepoints_and_system_python(self):
        with (
            patch.object(preflight.platform, "system", return_value="Linux"),
            patch.object(preflight.platform, "freedesktop_os_release", return_value={"ID": "ubuntu"}),
            patch.object(preflight.os, "geteuid", return_value=0, create=True),
            patch.object(preflight.os, "access", return_value=True) as access,
            patch.object(preflight.subprocess, "run") as probe,
        ):
            probe.return_value.stdout = "3.12.3\n/usr/lib/python3/dist-packages/bcc/__init__.py\n"
            result = preflight.check()
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["python_version"], "3.12.3")
            self.assertEqual(probe.call_args.args[0][:2], ["/usr/bin/python3", "-I"])
            checked_paths = [str(call.args[0]).replace("\\", "/") for call in access.call_args_list]
            self.assertTrue(all(
                any(path.endswith(f"/{point}/id") for path in checked_paths)
                for point, _ in preflight.HOOKS
            ))
            access.side_effect = lambda path, mode: not str(path).replace("\\", "/").endswith("module_free/id")
            probe.side_effect = subprocess.CalledProcessError(1, "python3", stderr="No module named bcc")
            errors = preflight.check()["errors"]
            self.assertTrue(any("Required tracepoints unavailable" in error for error in errors))
            self.assertTrue(any("No module named bcc" in error for error in errors))


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        kill_signal = patch.object(runner.signal, "SIGKILL", 9, create=True)
        kill_signal.start()
        self.addCleanup(kill_signal.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.journal = self.root / "trial.jsonl"
        self.ready_ns = 100
        self.workload = {"pid": 42, "started_ns": 110, "finished_ns": 200}

    def start_journal(self):
        write_rows(self.journal, {"event": "trial_start"}, {"event": "trial_ready", "ts_ns": self.ready_ns})

    def test_partial_ready_waits_and_early_exit_is_an_error(self):
        write_rows(self.journal, {"event": "trial_start"})
        with self.journal.open("ab") as stream:
            stream.write(b'{"event":"trial_ready","ts_ns":100}')
        child = Mock()
        child.poll.return_value = None
        with self.assertRaisesRegex(runner.TrialError, "Timed out"), (
            patch.object(runner.time, "monotonic", side_effect=[0, 0, 2])
        ), patch.object(runner.time, "sleep"):
            runner.wait_ready(child, self.journal, 1, 90)
        with self.journal.open("ab") as stream:
            stream.write(b"\n")
        self.assertEqual(runner.wait_ready(child, self.journal, 1, 90), 100)
        child.poll.return_value = 9
        child.returncode = 9
        with self.assertRaisesRegex(runner.TrialError, "exited before readiness"):
            runner.wait_ready(child, self.journal, 1, 90)

    def test_invalid_journal_cannot_open_readiness_gate(self):
        self.journal.write_bytes(b'{"event":"trial_start"}\n{bad}\n')
        child = Mock()
        child.poll.return_value = None
        with self.assertRaisesRegex(runner.TrialError, "invalid JSON"):
            runner.wait_ready(child, self.journal, 1, 90)

    def test_incomplete_or_invalid_telemetry(self):
        cases = [
            ([], "no trial_end"),
            ([dict(END, perf_lost=1)], "loss-free"),
            ([dict(END, bpf_failures=True)], "loss-free"),
            ([END], "matching fork, exec and exit"),
            ([END, END], "unexpected trial record"),
        ]
        for rows, message in cases:
            with self.subTest(rows=rows):
                self.start_journal()
                write_rows(self.journal, *rows, mode="a")
                with self.assertRaisesRegex(runner.TrialError, message):
                    runner.validate_journal(self.journal, self.ready_ns, self.workload, {})

    def test_workload_events_must_match_pid_generation_and_window(self):
        rows = [
            {"event": event, "pid": 42, "start_ns": 115, "ts_ns": 120 + offset}
            for offset, event in enumerate(runner.PROCESS_EVENTS)
        ]
        for change in ({"start_ns": 116}, {"pid": 99}, {"ts_ns": 201}, {"ts_ns": 119}):
            self.start_journal()
            write_rows(self.journal, rows[0], rows[1], dict(rows[2], **change), END, mode="a")
            with self.assertRaisesRegex(runner.TrialError, "matching fork, exec and exit"):
                runner.validate_journal(self.journal, self.ready_ns, self.workload, {})

    def test_cleanup_escalates_only_for_owned_group(self):
        child = Mock(pid=42, returncode=-9)
        child.poll.side_effect = [None, None, None, -9]
        child.wait.side_effect = [subprocess.TimeoutExpired("monitor", 2)] * 2 + [-9]
        with patch.object(runner.subprocess, "Popen", return_value=child) as launch, (
            patch.object(runner.os, "killpg", create=True)
        ) as send:
            with self.assertRaises(KeyboardInterrupt):
                with runner.managed(["monitor"]):
                    raise KeyboardInterrupt
        self.assertTrue(launch.call_args.kwargs["start_new_session"])
        self.assertEqual([call.args for call in send.call_args_list],
                         [(42, sig) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL)])

    def test_real_harmless_child_runs_only_after_mocked_monitor_is_ready(self):
        output = self.root / "run"
        monitor = Mock(pid=61000, returncode=None)
        monitor.poll.side_effect = lambda: monitor.returncode
        real_popen = subprocess.Popen
        observed = {}

        def launch(command, **kwargs):
            if command[2] == str(runner.MONITOR):
                path = Path(command[3])
                observed["ready"] = time.monotonic_ns()
                write_rows(path, {"event": "trial_start"}, {"event": "trial_ready", "ts_ns": observed["ready"]})
                kwargs["stdout"].write(b"mock monitor stdout\n")
                kwargs["stderr"].write(b"mock monitor stderr\n")
                return monitor
            self.assertEqual(command, [sys.executable, "-I", "-c", "pass"])
            self.assertTrue((output / "trial.jsonl").read_text().endswith("\n"))
            observed["workload_ns"] = time.monotonic_ns()
            observed["child"] = real_popen(command, **kwargs)
            return observed["child"]

        def finish(timeout):
            now = time.monotonic_ns()
            time.sleep(max(0, (observed["ready"] + 1_000_000_000 - now) / 1e9))
            rows = [
                {"event": event, "pid": observed["child"].pid,
                 "start_ns": observed["workload_ns"], "ts_ns": observed["workload_ns"] + offset}
                for offset, event in enumerate(runner.PROCESS_EVENTS)
            ]
            write_rows(output / "trial.jsonl", *rows, END, mode="a")
            monitor.returncode = 0
            return 0

        monitor.wait.side_effect = finish
        with patch.object(preflight, "check", return_value={"errors": [], "python": sys.executable}), (
            patch.object(runner.subprocess, "Popen", side_effect=launch)
        ), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.run(output, 1, 1), 0)
        status = json.loads((output / "status.json").read_text())
        self.assertEqual(status["status"], "telemetry-valid")
        self.assertGreaterEqual(status["workload"]["started_ns"], status["ready_ns"])
        self.assertEqual(status["workload"]["start_generation_ns"], observed["workload_ns"])
        self.assertEqual(status["workload"]["exit_code"], 0)
        self.assertIn("mock monitor stdout", (output / "monitor.stdout.log").read_text())
        self.assertIn("mock monitor stderr", (output / "monitor.stderr.log").read_text())
        with self.assertRaises(FileExistsError):
            runner.run(output, 1, 1)

    def test_timeout_and_interrupt_reap_monitor_and_retain_evidence(self):
        for index, (error, code) in enumerate(((runner.TrialError("readiness timeout"), 1),
                                                (KeyboardInterrupt(), 130))):
            with self.subTest(code=code):
                output = self.root / str(index)
                monitor = Mock(pid=42, returncode=None)
                monitor.poll.side_effect = [None, -2]
                monitor.wait.return_value = -2
                with (
                    patch.object(preflight, "check", return_value={"errors": [], "python": sys.executable}),
                    patch.object(runner.subprocess, "Popen", return_value=monitor) as launch,
                    patch.object(runner, "wait_ready", side_effect=error),
                    patch.object(runner.os, "killpg", create=True) as send,
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(runner.run(output, 1, 1), code)
                self.assertEqual(launch.call_count, 1)
                send.assert_called_once_with(42, signal.SIGINT)
                monitor.wait.assert_called_once_with(timeout=runner.STOP_TIMEOUT)
                self.assertTrue((output / "monitor.stderr.log").exists())
                status = json.loads((output / "status.json").read_text())
                self.assertEqual(status["status"], "inconclusive")
                self.assertEqual(status["monitor_pid"], 42)

    def test_completion_timeout_is_inconclusive_and_reaps_monitor(self):
        monitor = Mock(pid=42, returncode=None)
        monitor.poll.side_effect = [None, -2]
        monitor.wait.side_effect = [subprocess.TimeoutExpired("monitor", 5), -2]
        child = Mock(pid=43, returncode=0)
        child.poll.return_value = 0
        output = self.root / "completion"
        with (
            patch.object(preflight, "check", return_value={"errors": [], "python": sys.executable}),
            patch.object(runner.subprocess, "Popen", side_effect=[monitor, child]),
            patch.object(runner, "wait_ready", return_value=time.monotonic_ns()),
            patch.object(runner.os, "killpg", create=True) as send,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(runner.run(output, 1, 1), 1)
        send.assert_called_once_with(42, signal.SIGINT)
        status = json.loads((output / "status.json").read_text())
        self.assertEqual(status["status"], "inconclusive")
        self.assertIn("completion deadline", status["reason"])

    def test_failed_preflight_records_not_run_and_does_not_launch_monitor(self):
        with patch.object(preflight, "check", return_value={"errors": ["missing BCC"]}), (
            patch.object(runner.subprocess, "Popen")
        ) as launch, contextlib.redirect_stdout(io.StringIO()):
            output = self.root / "preflight"
            self.assertEqual(runner.run(output, 1, 1), 1)
        launch.assert_not_called()
        status = json.loads((output / "status.json").read_text())
        self.assertEqual((status["status"], status["reason"]), ("not-run", "missing BCC"))
