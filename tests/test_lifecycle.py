import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from detection.lifecycle import ModuleLedger, ProcessLedger
from ebpf.lifecycle_monitor import trial


class ModuleLedgerTests(unittest.TestCase):
    def test_benign_module_visibility_and_during_unload(self):
        ledger = ModuleLedger(grace_ns=20)
        ledger.observe("normal", "module_load", 1)
        self.assertEqual(ledger.reconcile(set(), set(), 10), [])
        visible, = ledger.reconcile({"normal"}, {"normal"}, 12)
        self.assertEqual((visible["event"], visible["elapsed_ns"]), ("module_first_visible", 11))
        self.assertEqual(ledger.reconcile(set(), {"normal"}, 30), [])
        ledger.observe("normal", "module_free", 31)
        self.assertEqual(ledger.reconcile(set(), set(), 40), [])

    def test_candidate_requires_grace_two_samples_and_no_matching_free(self):
        ledger = ModuleLedger(grace_ns=20)
        ledger.observe("sample", "module_load", 10)
        self.assertEqual(ledger.reconcile(set(), {"sample"}, 29), [])
        self.assertEqual(ledger.reconcile(set(), {"sample"}, 30), [])
        alert, = ledger.reconcile(set(), {"sample"}, 31)
        self.assertEqual((alert["event"], alert["missing_from"]), ("hidden_module_candidate", ["/proc/modules"]))
        self.assertEqual(ledger.reconcile(set(), {"sample"}, 32), [])

    def test_old_free_does_not_clear_a_new_generation(self):
        ledger = ModuleLedger(grace_ns=5)
        ledger.observe("sample", "module_load", 20)
        ledger.observe("sample", "module_free", 10)
        ledger.reconcile(set(), set(), 25)
        alert, = ledger.reconcile(set(), set(), 30)
        self.assertEqual(alert["load_ns"], 20)


class ProcessLedgerTests(unittest.TestCase):
    def test_short_lived_process_and_single_missing_sample_do_not_alert(self):
        ledger = ProcessLedger()
        ledger.observe(12, 100, "process_fork", 1)
        self.assertEqual(ledger.reconcile({(12, 100)}, set(), 5), [])
        ledger.observe(12, 100, "process_exit", 6)
        self.assertEqual(ledger.reconcile(set(), set(), 10), [])

    def test_only_two_successive_samples_with_matching_kernel_identity_alert(self):
        ledger = ProcessLedger()
        ledger.observe(12, 100, "process_fork", 1)
        ledger.observe(12, 100, "process_exec", 2)
        self.assertEqual(ledger.reconcile({(12, 100)}, set(), 5), [])
        self.assertEqual(ledger.reconcile({(12, 101)}, set(), 10), [])
        self.assertEqual(ledger.reconcile({(12, 100)}, set(), 15), [])
        candidate, = ledger.reconcile({(12, 100)}, set(), 20)
        self.assertEqual((candidate["pid"], candidate["previous_missing_ns"], candidate["elapsed_ns"]), (12, 15, 19))

    def test_pid_reuse_and_out_of_order_exit_do_not_resurrect_old_task(self):
        ledger = ProcessLedger()
        ledger.observe(12, 100, "process_exit", 3)
        ledger.observe(12, 100, "process_fork", 1)
        ledger.observe(12, 200, "process_fork", 5)
        old_view = {(12, 100)}
        self.assertEqual(ledger.reconcile(old_view, set(), 10), [])
        self.assertEqual(ledger.reconcile(old_view, set(), 15), [])

    def test_perf_loss_marks_whole_trial_inconclusive(self):
        class FakeBpf:
            def __init__(self, src_file):
                assert Path(src_file).is_file()

            def __getitem__(self, name):
                return self if isinstance(name, str) else SimpleNamespace(value=0)

            def open_perf_buffer(self, receive, page_cnt, lost_cb):
                self.lost_cb = lost_cb

            def attach_raw_tracepoint(self, tp, fn_name):
                pass

            def detach_raw_tracepoint(self, tp):
                pass

            def perf_buffer_poll(self, timeout):
                if timeout:
                    self.lost_cb(3)

        journal = io.StringIO()
        with patch.dict(sys.modules, {"bcc": SimpleNamespace(BPF=FakeBpf)}):
            self.assertFalse(trial(journal, duration=1, sample_ms=10, grace_ms=20))
        result = json.loads(journal.getvalue().splitlines()[-1])
        self.assertEqual(result["status"], "telemetry-invalid/inconclusive")
        self.assertEqual(result["perf_lost"], 3)
        self.assertIsNone(result["error"])
