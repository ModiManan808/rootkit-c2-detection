"""Record real loopback packets and listener timestamps for one lab run."""

import argparse
import csv
import shutil
import signal
import subprocess
import sys
import time
from collections import Counter, deque
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timezone
from http.client import HTTPConnection
from pathlib import Path
from threading import Event

from scapy.all import IP, TCP, AsyncSniffer, conf, resolve_iface, wrpcap, PcapReader

MODULE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_DIR.parent))

from detection.beacon_detector import check_in_packet, pcap_check_ins, read_csv
from detection.lab_network import HOST_ONLY, LOOPBACK, PORT, lab_pair

IRREGULAR_GAPS = (0, 0.3, 0.2, 4, 0.4, 0.1, 3, 2, 0.2, 0.4, 4.5, 0.3, 3)
HEALTH_CHECK_GAPS = (0,) + (2,) * 12


def listener_ready(path):
    if not path.is_file():
        return False
    with path.open(encoding="utf-8") as log:
        return log.readline().strip() == "timestamp,source"


def capture_drain(expected, target=LOOPBACK, source=None, port=PORT):
    requests, responses = set(), set()
    complete = Event()

    def observe(packet):
        request = check_in_packet(packet, target, source, port)
        if request is not None:
            requests.add(request[0])
        elif IP in packet and TCP in packet:
            ip, tcp = packet[IP], packet[TCP]
            if (ip.src == target and tcp.sport == port and (source is None or ip.dst == source)
                    and bytes(tcp.payload).startswith(b"HTTP/1.0 204 ")):
                responses.add((ip.dst, tcp.dport, ip.src, tcp.sport))
        if len(requests & responses) >= expected:
            complete.set()

    return complete, observe


def benign_requests(gaps=IRREGULAR_GAPS, *, display_log=None, target=LOOPBACK, source=None, observe=None, port=PORT, headers=None) -> int:
    for gap in gaps:
        time.sleep(gap)
        with closing(HTTPConnection(target, port, timeout=5,
                                    source_address=(source, 0) if source else None)) as connection:
            connection.request("POST", "/check-in", b'{"event":"check-in"}', {"Content-Type": "application/json", **(headers or {})})
            with connection.getresponse() as response:
                if response.status != 204:
                    raise RuntimeError(f"listener returned HTTP {response.status}")
                timestamp, client = datetime.now(timezone.utc).isoformat(), source or LOOPBACK
                if display_log is not None:
                    with display_log.open(newline="", encoding="utf-8") as evidence:
                        reader = csv.reader(evidence)
                        next(reader)
                        timestamp, client = deque(reader, maxlen=1)[0]
                    print(f"{timestamp}  {client}  POST /check-in  HTTP {response.status}", flush=True)
                elif source:
                    print(f"HTTP {response.status} from {target} at {timestamp}", flush=True)
                if observe:
                    observe({"timestamp": timestamp, "source": client, "target": target, "status": response.status})
    return len(gaps)


@contextmanager
def local_listener(output_dir, show_requests):
    csv_path = output_dir / "checkins.csv"
    with (output_dir / "listener.log").open("x", encoding="utf-8") as log, subprocess.Popen(
        [sys.executable, str(MODULE_DIR / "listener.py"), str(csv_path)],
        stdout=log, stderr=subprocess.STDOUT,
    ) as listener:
        try:
            deadline = time.monotonic() + 5
            while not listener_ready(csv_path) and listener.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if not listener_ready(csv_path) or listener.poll() is not None:
                raise RuntimeError(f"listener did not start; see {log.name}")
            if show_requests:
                print(f"Listener PID {listener.pid} listening at http://127.0.0.1:8765/check-in.", flush=True)
            yield csv_path
        finally:
            if listener.poll() is None:
                listener.terminate()
                try:
                    listener.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    listener.kill()
                    listener.wait()
            if show_requests:
                print(f"Listener PID {listener.pid} stopped.", flush=True)


@contextmanager
def defensive_capture(interface, capture_filter, path):
    binary = shutil.which("dumpcap")
    if not binary:
        raise ValueError("The capture-only dumpcap executable is unavailable.")
    command = [binary, "-q", "-p", "-P", "-i", interface, "-f", capture_filter,
               "-a", "duration:90", "-a", "filesize:4096", "-w", str(path)]
    diagnostic = path.with_name("dumpcap.log")
    with diagnostic.open("xb") as log, subprocess.Popen(command, stdout=log, stderr=log) as child:
        try:
            deadline = time.monotonic() + 10
            while child.poll() is None and not path.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            if child.poll() is not None or not path.is_file():
                raise ValueError(f"Capture did not become ready. See {diagnostic}.")
            yield
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        if child.returncode:
            raise ValueError(f"Capture shutdown was incomplete. See {diagnostic}.")


def capture(output_dir: Path, duration: int, benign: bool, *, demo: bool = False,
            health_checks: bool = False, show_requests: bool = False,
            target=LOOPBACK, source=None, interface=None, emit=None, port=PORT, subnet=HOST_ONLY,
            headers=None, use_dumpcap=False) -> None:
    distributed = target != LOOPBACK or source is not None or interface is not None
    if (health_checks or distributed) and not benign:
        raise ValueError("Health checks and distributed capture require the benign path.")
    if distributed:
        source, target = lab_pair(source, target, subnet)
        if not interface:
            raise ValueError("Select the Ubuntu host-only capture interface.")
        if source not in resolve_iface(interface).ips.get(4, []):
            raise ValueError(f"{interface} does not have the selected Ubuntu IPv4 address {source}.")
    output_dir.mkdir(parents=True, exist_ok=False)
    capture_path = output_dir / "traffic.pcap"
    gaps = HEALTH_CHECK_GAPS if health_checks else IRREGULAR_GAPS
    drained, observe_packet = capture_drain(len(gaps), target, source, port)
    ready = Event()
    capture_filter = f"tcp and host {target} and port {port}"
    if source:
        capture_filter += f" and host {source}"

    listener = nullcontext(None) if distributed else local_listener(output_dir, show_requests)
    if use_dumpcap:
        if not benign or not sys.platform.startswith("linux"):
            raise ValueError("Managed packet capture requires a benign Linux lab run.")
        with listener as csv_path, defensive_capture(interface or str(conf.loopback_name), capture_filter, capture_path):
            if emit:
                emit("capture", "started")
                emit("activity", "Capturing packets and sending benign HTTP requests")
            acknowledged = benign_requests(gaps, target=target, source=source, port=port, headers=headers,
                                            display_log=csv_path if csv_path and show_requests else None,
                                            observe=(lambda row: emit("request", row)) if emit else None)
            time.sleep(1)
        if emit:
            emit("capture", "stopped")
            emit("activity", "Packet capture stopped")
        with PcapReader(str(capture_path)) as packets:
            for packet in packets:
                observe_packet(packet)
        observed = Counter(endpoint[0] for endpoint, _ in pcap_check_ins(capture_path, target, source, port))
        recorded = sum(observed.values())
        logged = {client: len(stamps) for client, stamps in read_csv(csv_path).items()} if csv_path else observed
        if not drained.is_set() or recorded != acknowledged or observed != logged:
            raise ValueError(f"Managed capture did not reconcile: {recorded}/{acknowledged} requests or incomplete responses.")
        return

    with listener as csv_path, conf.L2listen(iface=interface or conf.loopback_name, filter=capture_filter) as socket:
        sniffer = AsyncSniffer(opened_socket=socket, started_callback=ready.set, prn=observe_packet if benign else None)
        sniffer.start()
        try:
            if not ready.wait(5):
                raise RuntimeError("packet capture did not start")
            if emit:
                emit("capture", "started")
                emit("activity", "Capturing packets and sending benign HTTP requests")
            if benign:
                acknowledged = benign_requests(gaps, display_log=csv_path if show_requests else None,
                                                target=target, source=source, port=port, headers=headers,
                                                observe=(lambda row: emit("request", row)) if emit else None)
                drained.wait(5)
                if not demo:
                    print(f"Acknowledged benign check-ins: {acknowledged}")
            else:
                subprocess.run(
                    [sys.executable, str(MODULE_DIR / "beacon_agent.py"), "--duration", str(duration)],
                    check=True, stdout=subprocess.DEVNULL if demo else None,
                )
        finally:
            if sniffer.running:
                packets = sniffer.stop()
            else:
                sniffer.join(timeout=5)
                packets = sniffer.results
            if packets:
                wrpcap(str(capture_path), packets)
            if emit:
                emit("capture", "stopped")
                emit("activity", "Packet capture stopped")
        if not packets:
            raise RuntimeError("capture contained no packets")
        if benign:
            observed = Counter(endpoint[0] for endpoint, _ in pcap_check_ins(capture_path, target, source, port))
            logged = ({client: len(stamps) for client, stamps in read_csv(csv_path).items()}
                      if csv_path else {source: len(gaps)})
            if not drained.is_set() or observed != logged or sum(observed.values()) != acknowledged:
                raise RuntimeError(
                    f"Benign capture did not reconcile: {acknowledged} acknowledged, "
                    f"{sum(logged.values())} {'in listener CSV' if csv_path else 'planned'}, "
                    f"{sum(observed.values())} in PCAP. All 204 exchanges captured: {drained.is_set()}. Raw PCAP retained."
                )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="new directory for capture and listener evidence")
    parser.add_argument("--duration", type=int, default=180, help="beacon run time in seconds (default: 180)")
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--benign", action="store_true", help="send 13 irregular local status requests")
    workload.add_argument("--health-checks", action="store_true", help="send 13 periodic benign localhost health checks")
    parser.add_argument("--show-requests", action="store_true", help="print live listener timestamps for benign requests")
    parser.add_argument("--demo", action="store_true", help="narrate this local capture")
    args = parser.parse_args()
    if args.duration <= 0:
        parser.error("--duration must be positive")
    if args.show_requests and not (args.benign or args.health_checks):
        parser.error("--show-requests requires --benign or --health-checks")
    if args.demo:
        from demo import presentation

        sample = "periodic benign health checks" if args.health_checks else (
            "irregular comparison requests" if args.benign else "repeated check-ins"
        )
        presentation.phase(f"Capturing {sample}", "The listener logs accepted requests while we record packets on this computer.")
    try:
        capture(args.output_dir, args.duration, args.benign or args.health_checks, demo=args.demo,
                health_checks=args.health_checks, show_requests=args.show_requests)
        if args.demo:
            with (args.output_dir / "checkins.csv").open(encoding="utf-8", newline="") as evidence:
                count = sum(1 for _ in csv.DictReader(evidence))
            presentation.result(f"The listener accepted {count} requests. The packet recording was saved.")
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        if args.demo:
            presentation.result("The local capture did not finish.", "INCONCLUSIVE")
        parser.exit(1, f"Capture failed: {exc}\n")


if __name__ == "__main__":
    main()
