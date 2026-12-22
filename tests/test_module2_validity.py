import json
import runpy
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from scapy.all import Ether, IP, TCP, PcapReader, wrpcap

from demo import run_module2_demo as demo
from detection.capture_provenance import (
    CHECKSUM_OPERATION, PCAP_ENVELOPE, read_checksum_provenance, verify_checksum_copy, verify_pcap_envelope,
)
from detection.correlation.network_controls import comparison, trial_result
from detection.detection_result import DetectionStatus, EvidenceOrigin
from detection.run_manifest import fingerprint


class Module2ValidityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_drain_waits_for_every_distinct_request_and_response(self):
        module = runpy.run_path(str(demo.ROOT / "module2-c2-beacon/capture_run.py"))
        ready, observe = module["capture_drain"](2)
        for port in (23000, 23001):
            request = IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=port, dport=8765) / b"POST /check-in HTTP/1.1"
            observe(request)
            observe(request)
        self.assertFalse(ready.is_set())
        for port in (23000, 23001):
            self.assertFalse(ready.is_set())
            response = IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=8765, dport=port) / b"HTTP/1.0 204 No Content"
            observe(response)
        self.assertTrue(ready.is_set())

    def make_replay_pair(self):
        archived, listener = demo.archive_paths("benign")
        raw = self.root / "traffic.pcap"
        replay = self.root / "checksum-corrected.pcap"
        with PcapReader(str(archived)) as reader:
            packets = list(reader)
        for packet in packets:
            packet[TCP].chksum = 1
        wrpcap(str(raw), packets)
        for packet in packets:
            del packet[IP].chksum
            del packet[TCP].chksum
        wrpcap(str(replay), packets)
        record = self.root / "normalization.json"
        record.write_text(json.dumps(dict(operation=CHECKSUM_OPERATION, version="synthetic fixture",
                                          raw_sha256=fingerprint(raw), derived_sha256=fingerprint(replay))),
                          encoding="utf-8")
        return raw, replay, record, listener

    def test_checksum_provenance_rejects_timestamps_and_payload_changes(self):
        raw, replay, record, _ = self.make_replay_pair()
        before = fingerprint(raw)
        self.assertEqual(read_checksum_provenance(raw, replay, record)["raw_sha256"], before)
        with PcapReader(str(replay)) as reader:
            packets = list(reader)
        packets[-1].time += 1
        wrpcap(str(replay), packets)
        with self.assertRaisesRegex(ValueError, "timestamps"):
            verify_checksum_copy(raw, replay)
        packets[-1].time -= 1
        packets[-1][IP].ttl -= 1
        del packets[-1][IP].chksum
        wrpcap(str(replay), packets)
        with self.assertRaisesRegex(ValueError, "non-checksum bytes"):
            verify_checksum_copy(raw, replay)
        self.assertEqual(fingerprint(raw), before)

    def test_tcprewrite_integration_preserves_microsecond_and_nanosecond_envelopes(self):
        import subprocess

        for nano in (False, True):
            with self.subTest(nano=nano):
                folder = self.root / str(nano)
                folder.mkdir()
                raw = folder / "raw.pcap"
                frames = [
                    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                    IP(src="192.168.206.130", dst="192.168.206.129", chksum=1) /
                    TCP(sport=21000 + i, dport=8765, chksum=1) / b"POST /check-in HTTP/1.1"
                    for i in range(2)
                ]
                for i, frame in enumerate(frames):
                    frame.time = Decimal("2099.023907109" if nano else "2099.023907") + i
                    frame.wirelen = len(frame)
                wrpcap(str(raw), frames, nano=nano, snaplen=262144)
                raw_sha = fingerprint(raw)

                def rewrite(command, **kwargs):
                    if command[-1] == "--version":
                        return subprocess.CompletedProcess(command, 0, "tcprewrite version 4.5.2", "")
                    output = command[-1].split("=", 1)[1]
                    for i, frame in enumerate(frames):
                        frame.time = Decimal("2099.023907") + i
                        del frame[IP].chksum
                        del frame[TCP].chksum
                    wrpcap(output, frames, nano=False, snaplen=65535)
                    return subprocess.CompletedProcess(command, 0)

                with patch.object(demo.subprocess, "run", side_effect=rewrite):
                    corrected, provenance = demo.normalize_capture(raw, "fixture-tcprewrite")
                verify_pcap_envelope(raw, corrected)
                recorded = read_checksum_provenance(raw, corrected, provenance)
                self.assertEqual(recorded["envelope"], PCAP_ENVELOPE)
                self.assertEqual(recorded["raw_sha256"], raw_sha)
                self.assertEqual(fingerprint(raw), raw_sha)
                self.assertNotEqual(recorded["derived_sha256"], raw_sha)

    def test_replay_provenance_survives_import_and_timing_uses_raw(self):
        raw, replay, record, listener = self.make_replay_pair()
        sample = demo.Sample("control", "benign", "live", raw, listener, replay_pcap=replay, normalization=record)
        unavailable = dict(version=None, reason="Unavailable", profile_hashes={})
        paths = [(tool, demo.capture_trial(self.root, tool, "benign", unavailable, {}, sample=sample))
                 for tool in ("suricata", "zeek")]
        rows = comparison(paths, 0.40, EvidenceOrigin.LIVE)
        self.assertEqual([row["status"] for row in rows[:2]], ["not run", "not run"])
        self.assertEqual(rows[0]["raw_output"]["capture_sha256"], fingerprint(replay))
        self.assertEqual(rows[0]["raw_output"]["raw_capture_sha256"], fingerprint(raw))
        self.assertEqual(rows[-1]["raw_output"]["capture_sha256"], fingerprint(raw))
        self.assertTrue(rows[-1]["evidence_path"].endswith("raw-capture.pcap"))

    def test_unreconciled_input_is_inconclusive_and_never_replayed(self):
        pcap, listener = demo.archive_paths("benign")
        sample = demo.Sample("mismatch", "benign", "live", pcap, listener, "Listener 13, PCAP 12.")
        with patch.object(demo.subprocess, "run", side_effect=AssertionError("must not replay")):
            trial = demo.capture_trial(self.root, "suricata", "benign",
                                       dict(version="fixture", reason=None, profile_hashes={}), {}, sample=sample)
        result, eligible = trial_result("suricata", trial, EvidenceOrigin.LIVE)
        self.assertIsNone(eligible)
        self.assertIs(result.status, DetectionStatus.INCONCLUSIVE)
        self.assertEqual(result.raw_output["collection"], "not-run")
        self.assertEqual(fingerprint(trial.parent / "capture.pcap"), fingerprint(pcap))
