import tempfile
import unittest
from pathlib import Path

from scapy.all import IP, TCP, wrpcap

from detection.beacon_detector import run
from detection.detection_result import DetectionStatus


class BeaconPcapTests(unittest.TestCase):
    def test_counts_unique_client_requests_and_ignores_other_packets(self):
        packets = []
        for index in range(11):
            packet = (
                IP(src="127.0.0.1", dst="127.0.0.1")
                / TCP(sport=10000 + index, dport=8765, seq=index)
                / b"POST /check-in HTTP/1.1\r\n"
            )
            packet.time = 100 + index * 10
            packets.extend((packet, packet.copy()))
        packets.append(IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=8765, dport=10000) / b"HTTP/1.0 204")
        packets.append(IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=10000, dport=8765) / b"GET / HTTP/1.1")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.pcap"
            wrpcap(str(path), packets)
            result, = run(path)
        self.assertEqual(result.status, DetectionStatus.DETECTED)
        self.assertEqual(result.raw_output["check_ins"], 11)
        self.assertEqual(result.raw_output["mean_seconds"], 10)

    def test_invalid_capture_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.pcap"
            path.write_bytes(b"not a capture")
            with self.assertRaisesRegex(ValueError, "invalid packet capture"):
                run(path)
