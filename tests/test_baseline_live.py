import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from detection import baseline_live
from detection.run_manifest import Run

WINDOW = ("2026-01-01T12:00:00+00:00", "2026-01-01T12:01:00+00:00")


class BaselineLiveTests(unittest.TestCase):
    def test_fixed_audit_query_and_scanner_commands(self):
        with patch.object(baseline_live.shutil, "which", side_effect=lambda name, **_: f"/usr/bin/{name}"):
            self.assertEqual(baseline_live.command_for("auditd", Path("evidence"), WINDOW), [
                "/usr/bin/ausearch", "--input-logs", "-k", "module_load", "--start", "01/01/2026", "12:00:00",
                "--end", "01/01/2026", "12:01:00",
            ])
            self.assertIn("--nomow", baseline_live.command_for("rkhunter", Path("evidence"), WINDOW))
            self.assertEqual(baseline_live.command_for("chkrootkit", Path("evidence"), WINDOW), ["/usr/bin/chkrootkit"])

    def test_execution_progress_results_and_interruption_preserve_evidence(self):
        for tool, code, expected in (("chkrootkit", 0, "completed"), ("chkrootkit", 2, "failed"),
                                     ("rkhunter", 1, "inconclusive"), ("chkrootkit", None, "interrupted")):
            with self.subTest(tool=tool, code=code), tempfile.TemporaryDirectory() as folder:
                run = Run(Path(folder) / "fixture", "observe")
                snapshots = []

                @contextmanager
                def fake_process(*args, stdout, stderr, **kwargs):
                    stdout.write(b"Fixture scanner output\n")
                    stdout.flush()
                    child = Mock(returncode=code)
                    child.poll.side_effect = [None, code] if code is not None else [None]
                    if code is None:
                        child.wait.side_effect = KeyboardInterrupt
                    yield child

                with patch.object(baseline_live.shutil, "which", return_value="fixture"), patch.object(baseline_live, "managed", fake_process):
                    if code is None:
                        with self.assertRaises(KeyboardInterrupt):
                            baseline_live.execute(run, tool, WINDOW, snapshots.append)
                    else:
                        baseline_live.execute(run, tool, WINDOW, snapshots.append)
                self.assertEqual([row["status"] for row in snapshots], ["running", expected])
                self.assertEqual(snapshots[-1]["run_id"], "fixture")
                self.assertIsNotNone(snapshots[-1]["elapsed"])
                self.assertIn("Fixture scanner output", snapshots[-1]["preview"])
                run.finish()
                self.assertIn(f"baseline-tools/{tool}/stdout.log", run.data["artifacts"])
                self.assertIn(f"baseline-{tool}", run.data["inputs"])

    def test_missing_tool_and_inactive_audit_do_not_start_scans(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(baseline_live, "managed") as launch:
            run = Run(Path(folder) / "fixture", "observe")
            with patch.object(baseline_live.shutil, "which", return_value=None):
                row = baseline_live.execute(run, "chkrootkit", WINDOW, None)
            self.assertEqual(row["status"], "not-run")
            with patch.object(baseline_live.shutil, "which", return_value="fixture"), patch.object(
                baseline_live.subprocess, "run", return_value=SimpleNamespace(stdout=b"pid 0\n", stderr=b"", returncode=0),
            ):
                row = baseline_live.execute(run, "auditd", WINDOW, None)
            self.assertEqual(row["status"], "not-run")
            self.assertEqual(row["observation_window"], list(WINDOW))
            launch.assert_not_called()
