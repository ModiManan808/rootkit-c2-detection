import json
import tempfile
import unittest
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from scapy.all import Ether, IP, TCP, wrpcap

from demo import dashboard, presentation, run_module2_demo as demo
from detection.beacon_detector import pcap_check_ins
from detection.correlation.network_controls import comparison
from detection.detection_result import EvidenceOrigin
from detection.lab_network import lab_pair


class TwoVmObserverTests(unittest.TestCase):
    def test_distributed_capture_and_transferred_csv_feed_existing_comparator(self):
        source, target = lab_pair("192.168.206.130", "192.168.206.129")
        with self.assertRaises(ValueError):
            lab_pair(source, "192.168.207.129")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            capture, listener = root / "traffic.pcap", root / "checkins.csv"
            packets, records = [], ["timestamp,source"]
            for index in range(13):
                packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                          / IP(src=source, dst=target) / TCP(sport=21000 + index, dport=8765)
                          / b"POST /check-in HTTP/1.1\r\n")
                packet.time = 1000 + 2 * index
                packets.append(packet)
                records.append(f"{datetime.fromtimestamp(packet.time, timezone.utc).isoformat()},{source}")
            wrpcap(str(capture), packets)
            listener.write_text("\n".join(records) + "\n", encoding="utf-8")
            self.assertEqual(list(pcap_check_ins(capture)), [])
            sample = demo.Sample("health", "benign", "live", capture, listener,
                                 network=dict(source=source, target=target, interface="host-only"))
            info = dict(version=None, reason="Unavailable", profile_hashes={})
            path = demo.capture_trial(root, "zeek", "benign", info, {}, sample=sample)
            rows = comparison([("zeek", path)], 0.40, EvidenceOrigin.LIVE)
            self.assertEqual(rows[-1]["raw_output"]["expected_http"], 13)
            self.assertEqual(rows[-1]["raw_output"]["control"], "false positive")
            records[-1] = f"2026-01-01T00:00:00+00:00,{source}"
            listener.write_text("\n".join(records) + "\n", encoding="utf-8")
            rejected = demo.capture_trial(root, "suricata", "benign", info, {}, sample=sample)
            rows = comparison([("suricata", rejected)], 0.40, EvidenceOrigin.LIVE)
            self.assertEqual([row["status"] for row in rows], ["inconclusive"])
            self.assertIn("timestamps", rows[0]["notes"])

    def test_observer_serves_real_updates_and_restricts_paths_and_methods(self):
        with tempfile.TemporaryDirectory() as folder:
            run = Path(folder)
            with ThreadingHTTPServer(("127.0.0.1", 0), dashboard.handler_for(run, dashboard.archived())) as server:
                thread = Thread(target=server.serve_forever)
                thread.start()
                try:
                    url = f"http://127.0.0.1:{server.server_port}"
                    with urlopen(f"{url}/state") as stream:
                        initial = json.load(stream)
                    self.assertEqual(initial["events"], [])
                    self.assertTrue(initial["archive"]["stages"]["After"])
                    walkthroughs = initial["archive"]["walkthroughs"]
                    self.assertTrue(walkthroughs["process"]["conventional"][0].startswith("ps -p"))
                    self.assertTrue(walkthroughs["module"]["conventional"][0].startswith("lsmod"))
                    self.assertTrue(walkthroughs["module"]["independent"])
                    self.assertEqual(walkthroughs["process"]["after"], walkthroughs["module"]["after"])
                    emit = presentation.observer(run)
                    emit("activity", "Observing a benign trial")
                    emit("request", {"status": 204})
                    with urlopen(f"{url}/state") as stream:
                        self.assertEqual([event["kind"] for event in json.load(stream)["events"]], ["activity", "request"])
                    for request, status in (
                        (Request(f"{url}/state", headers={"Host": "example.test"}), 403),
                        (Request(f"{url}/state", method="POST"), 501),
                        (f"{url}/observer.json", 404),
                    ):
                        with self.assertRaises(HTTPError) as raised:
                            urlopen(request)
                        self.assertEqual(raised.exception.code, status)
                finally:
                    server.shutdown()
                    thread.join(5)
                self.assertFalse(thread.is_alive())
