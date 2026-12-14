"""Record real loopback packets and listener timestamps for one lab run."""

import argparse
import csv
import subprocess
import sys
import time
from collections import deque
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from threading import Event

from scapy.all import AsyncSniffer, conf, wrpcap

MODULE_DIR = Path(__file__).resolve().parent
IRREGULAR_GAPS = (0, 0.3, 0.2, 4, 0.4, 0.1, 3, 2, 0.2, 0.4, 4.5, 0.3, 3)
HEALTH_CHECK_GAPS = (0,) + (2,) * 12


def benign_requests(gaps=IRREGULAR_GAPS, *, display_log: Path | None = None) -> int:
    for gap in gaps:
        time.sleep(gap)
        with closing(HTTPConnection("127.0.0.1", 8765, timeout=5)) as connection:
            connection.request("POST", "/check-in", b'{"event":"check-in"}', {"Content-Type": "application/json"})
            with connection.getresponse() as response:
                if response.status != 204:
                    raise RuntimeError(f"listener returned HTTP {response.status}")
                if display_log is not None:
                    with display_log.open(newline="", encoding="utf-8") as evidence:
                        reader = csv.reader(evidence)
                        next(reader)
                        timestamp, source = deque(reader, maxlen=1)[0]
                    print(f"{timestamp}  {source}  POST /check-in  HTTP {response.status}", flush=True)
    return len(gaps)


def capture(output_dir: Path, duration: int, benign: bool, *, demo: bool = False,
            health_checks: bool = False, show_requests: bool = False) -> None:
    if health_checks and not benign:
        raise ValueError("Health checks require the benign capture path")
    output_dir.mkdir(parents=True, exist_ok=False)
    with (output_dir / "listener.log").open("x", encoding="utf-8") as log:
        csv_path = output_dir / "checkins.csv"
        with subprocess.Popen(
            [sys.executable, str(MODULE_DIR / "listener.py"), str(csv_path)],
            stdout=log,
            stderr=subprocess.STDOUT,
        ) as listener:
            try:
                deadline = time.monotonic() + 5
                while not csv_path.exists() and listener.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if not csv_path.exists() or listener.poll() is not None:
                    raise RuntimeError(f"listener did not start; see {log.name}")
                if show_requests:
                    print(f"Listener PID {listener.pid} listening at http://127.0.0.1:8765/check-in.", flush=True)

                ready = Event()
                with conf.L2listen(
                    iface=conf.loopback_name, filter="tcp and host 127.0.0.1 and port 8765",
                ) as socket:
                    sniffer = AsyncSniffer(opened_socket=socket, started_callback=ready.set)
                    sniffer.start()
                    if not ready.wait(5):
                        if sniffer.running:
                            sniffer.stop()
                        else:
                            sniffer.join()
                        raise RuntimeError("loopback capture did not start")
                    try:
                        if benign:
                            gaps = HEALTH_CHECK_GAPS if health_checks else IRREGULAR_GAPS
                            acknowledged = benign_requests(gaps, display_log=csv_path if show_requests else None)
                            if not demo:
                                print(f"Acknowledged benign check-ins: {acknowledged}")
                        else:
                            subprocess.run(
                                [sys.executable, str(MODULE_DIR / "beacon_agent.py"), "--duration", str(duration)],
                                check=True,
                                stdout=subprocess.DEVNULL if demo else None,
                            )
                    finally:
                        packets = sniffer.stop()
                if not packets:
                    raise RuntimeError("capture contained no loopback packets")
                wrpcap(str(output_dir / "traffic.pcap"), packets)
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
        import csv

        sys.path.insert(0, str(MODULE_DIR.parent))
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
