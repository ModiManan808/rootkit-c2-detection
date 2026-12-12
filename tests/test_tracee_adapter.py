import json
import tempfile
import unittest
from pathlib import Path

from detection.adapters.tracee_adapter import comparison_rows


class TraceeTests(unittest.TestCase):
    def trial(self, directory, mode, events, **overrides):
        path = Path(directory) / f"{mode}.json"
        info = {
            "mode": mode, "version": "0.24.1", "kernel": "fixture-kernel",
            "specimen": "fixture-specimen", "selection": "fixture-selection",
            "btf": True, "kallsyms": True, "complete": True, "lost_events": 0,
            "events_file": f"{mode}.jsonl", **overrides,
        }
        path.write_text(json.dumps(info), encoding="utf-8")
        path.with_suffix(".jsonl").write_text("\n".join(map(json.dumps, events)), encoding="utf-8")
        return path

    def test_modes_are_separate_and_hits_require_specimen_attribution(self):
        with tempfile.TemporaryDirectory() as directory:
            generic = {"eventName": "syscall_hooking"}
            module_event = {"eventName": "hidden_kernel_module", "args": [{"name": "name", "value": "hide_module"}]}
            hook_event = {"eventName": "hooked_syscall", "args": [
                {"name": "syscall", "value": "getdents64"}, {"name": "owner", "value": "hide_process"},
            ]}
            out = self.trial(directory, "out-of-box", [generic])
            tuned = self.trial(directory, "tuned", [module_event, hook_event])
            rows = comparison_rows(out, tuned)
        self.assertEqual([row[:2] for row in rows["module"]], [("out-of-box", "MISSED"), ("tuned", "DETECTED")])
        self.assertEqual([row[1] for row in rows["process"]], ["MISSED", "PARTIAL"])
        self.assertIn("Unattributed events", rows["process"][0][2])

    def test_missing_prerequisites_or_loss_keep_results_inconclusive(self):
        with tempfile.TemporaryDirectory() as directory:
            out = self.trial(directory, "out-of-box", [], btf=False)
            tuned = self.trial(directory, "tuned", [], lost_events=None)
            rows = comparison_rows(out, tuned)
        self.assertEqual([row[1] for row in rows["module"]], ["INCONCLUSIVE", "INCONCLUSIVE"])
        self.assertIn("BTF False", rows["module"][0][2])

    def test_comparison_rejects_different_kernels(self):
        with tempfile.TemporaryDirectory() as directory:
            out = self.trial(directory, "out-of-box", [])
            tuned = self.trial(directory, "tuned", [], kernel="other-fixture")
            with self.assertRaisesRegex(ValueError, "same kernel and specimen"):
                comparison_rows(out, tuned)
