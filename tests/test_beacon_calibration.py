import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection.beacon_detector import load_cutoff, run
from detection.calibration import save_section
from detection.detection_result import DetectionStatus

FIT = runpy.run_path("module2-c2-beacon/calibrate_threshold.py")


class BeaconCalibrationTests(unittest.TestCase):
    def test_holdout_never_enters_development_fit(self):
        benign = [{"relative_stdev": x} for x in range(100, 110)]
        beacon = [{"relative_stdev": x} for x in range(10)]
        with patch.dict(FIT["calibrate"].__globals__, {"sample_scores": lambda paths, seen: paths}):
            result = FIT["calibrate"](benign, beacon, "fixture", False)
        samples = result["samples"]
        for label in ("benign", "beacon"):
            development = [sample["relative_stdev"] for sample in samples[f"development_{label}"]]
            test = [sample["relative_stdev"] for sample in samples[f"held_out_{label}"]]
            self.assertEqual((len(development), len(test)), (8, 2))
            self.assertTrue(set(development).isdisjoint(test))
        expected = FIT["fit_cutoff"](
            [s["relative_stdev"] for s in samples["development_beacon"]],
            [s["relative_stdev"] for s in samples["development_benign"]],
        )
        self.assertEqual(result["relative_stdev_cutoff"], expected)
        self.assertIsNone(result["held_out"]["fpr_wilson_95"])

    def test_duplicate_archive_is_rejected_and_small_fit_is_provisional(self):
        benign = Path("docs/evidence/benign_http_checkins.csv")
        beacon = Path("docs/evidence/beacon_checkins.csv")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            FIT["calibrate"]([benign, benign], [beacon], "archive fixture", True)
        result = FIT["calibrate"]([benign], [beacon], "archive fixture", False)
        self.assertTrue(result["provisional"])
        self.assertIsNone(result["held_out"])
        self.assertEqual(result["development"]["tp"], 1)
        self.assertEqual(result["development"]["tn"], 1)

    def test_detector_uses_config_and_warns_for_unset_or_provisional(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "calibration.json"
            with self.assertWarnsRegex(UserWarning, "default"):
                self.assertEqual(load_cutoff(path), 0.40)
            save_section(path, "beacon", {"relative_stdev_cutoff": 0.20, "provisional": True})
            with self.assertWarnsRegex(UserWarning, "provisional"):
                cutoff = load_cutoff(path)
            result, = run("docs/evidence/beacon_checkins.csv", cutoff=cutoff)
            self.assertEqual(result.status, DetectionStatus.MISSED)

    def test_wilson_interval_is_bounded_and_only_emitted_for_heldout(self):
        self.assertIsNone(FIT["metrics"]([0.1], [0.9] * 20, 0.4)["fpr_wilson_95"])
        lower, upper = FIT["metrics"]([0.1], [0.9] * 20, 0.4, held_out=True)["fpr_wilson_95"]
        self.assertAlmostEqual(lower, 0)
        self.assertAlmostEqual(upper, 0.1611, places=4)
