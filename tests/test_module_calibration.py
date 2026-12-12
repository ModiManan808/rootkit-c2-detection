import json
import runpy
import tempfile
import unittest
from pathlib import Path

from detection.calibration import read_config, save_section
from detection.lifecycle import ModuleLedger, ModuleVisibilityTiming
from ebpf.lifecycle_monitor import load_grace_ms

FIT = runpy.run_path("module1-rootkit/calibrate_grace_period.py")


class ModuleCalibrationTests(unittest.TestCase):
    def fixture(self, directory, *, failed=False, skip_absence=False):
        ms = 1_000_000
        start = {"event": "trial_start", "sample_ms": 250, "measure_module": "fixture", "kernel": "fixture"}
        ready = {"event": "trial_ready", "ts_ns": 0}
        end = {"event": "trial_end", "status": "telemetry-valid", "perf_lost": int(failed), "bpf_failures": 0}
        rows = [start, ready]
        timing = ModuleVisibilityTiming("fixture")
        for event, time, state, delays in (
            ("module_load", 10, {"fixture"}, (100, 350)),
            ("module_free", 700, set(), (170, 420)),
        ):
            rows.append({"event": event, "module": "fixture", "ts_ns": time * ms})
            self.assertIsNone(timing.sample((time * ms, event), state, state, (time + delays[0]) * ms))
            settled = timing.sample((time * ms, event), state, state, (time + delays[1]) * ms)
            if event != "module_free" or not skip_absence:
                rows.append(settled)
        path = Path(directory) / "fixture.jsonl"
        path.write_text("\n".join(json.dumps(row) for row in [*rows, end]), encoding="utf-8")
        return path

    def test_fitted_value_is_consumed_and_other_calibration_survives(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.fixture(directory)
            config = Path(directory) / "calibration.json"
            save_section(config, "beacon", {"relative_stdev_cutoff": 0.3})
            with self.assertWarnsRegex(UserWarning, "default"):
                self.assertEqual(load_grace_ms(config, 250), 2000)
            result = FIT["calibrate"]([fixture], "synthetic fixture", True)
            self.assertEqual(result["grace_ms"], 420)
            self.assertEqual(result["load"]["median_ms"], 350)
            self.assertEqual(result["unload"]["max_ms"], 420)
            save_section(config, "module", result)
            self.assertIn("beacon", read_config(config))
            with self.assertWarnsRegex(UserWarning, "provisional"):
                ledger = ModuleLedger(load_grace_ms(config, 250) * 1_000_000)
            ledger.observe("measured", "module_load", 0)
            self.assertEqual(ledger.reconcile(set(), set(), 419_000_000), [])
            self.assertEqual(ledger.reconcile(set(), set(), 420_000_000), [])
            alert, = ledger.reconcile(set(), set(), 670_000_000)
            self.assertEqual(alert["event"], "hidden_module_candidate")
            with self.assertRaisesRegex(ValueError, "requires --sample-ms 250"):
                load_grace_ms(config, 100)

    def test_incomplete_or_lossy_trials_and_duplicate_cycles_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "invalid telemetry"):
                FIT["read_cycles"](self.fixture(directory, failed=True))
            with self.assertRaisesRegex(ValueError, "lacks stable"):
                FIT["read_cycles"](self.fixture(directory, skip_absence=True))
            fixture = self.fixture(directory)
            with self.assertRaisesRegex(ValueError, "duplicate module cycle"):
                FIT["calibrate"]([fixture, fixture], "synthetic fixture", True)

    def test_split_view_sample_resets_measurement_and_p99_is_nearest_rank(self):
        timing = ModuleVisibilityTiming("fixture")
        transition = (1, "module_load")
        visible = {"fixture"}
        self.assertIsNone(timing.sample(transition, visible, visible, 2))
        self.assertIsNone(timing.sample(transition, visible, set(), 3))
        self.assertIsNone(timing.sample(transition, visible, visible, 4))
        result = timing.sample(transition, visible, visible, 5)
        self.assertEqual(result["first_sample_ns"], 4)
        self.assertEqual(FIT["p99"](list(range(1, 101))), 99)
