"""Serve the read-only research observer on IPv4 localhost."""

import argparse
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detection.correlation.saved_evidence import beacon_finding, rootkit_findings

ARCHIVE = ROOT / "docs/evidence"
ASSETS = Path(__file__).with_name("dashboard")
REPORTS = ("summary.docx", "rootkit_process_hiding.docx", "rootkit_module_hiding.docx", "http_beaconing.docx")


def archived():
    transcript = ARCHIVE / "full_demo_transcript.log"
    ebpf = ROOT / "ebpf/ground_truth_logs/ground_truth_run.log"
    lines = re.sub(r"\x1b\[[0-9;]*m|\x00", "", transcript.read_text(encoding="utf-8")).splitlines()
    stages = {}
    for label, terms in {
        "Before": ("is visible via ps", "Found a stale hide_module ("),
        "During": ("Process hidden from ps.", "hide_module ABSENT.", "despite lsmod"),
        "After": ("Modules unloaded, target process",),
    }.items():
        stages[label] = [line for line in lines if any(term in line for term in terms)]
    return {
        "rootkit": [row.to_dict() for row in rootkit_findings(transcript, ebpf)],
        "stages": stages,
        "logs": {name: (ARCHIVE / name).read_text(encoding="utf-8", errors="replace")[:2500]
                 for name in ("auditd_module_load.log", "rkhunter_full_scan.log")},
        "beacon": beacon_finding(ARCHIVE / "beacon_pcap_checkins.csv", ARCHIVE / "beacon_pcap_run.pcap").to_dict(),
    }


def handler_for(run, saved):
    class ObserverHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            port = self.server.server_port
            if self.headers.get("Host") not in {f"127.0.0.1:{port}", f"localhost:{port}"}:
                self.send_error(403)
                return
            path = self.path
            try:
                if path in ("/", "/observer.css", "/observer.js"):
                    name, kind = {
                        "/": ("index.html", "text/html"),
                        "/observer.css": ("observer.css", "text/css"),
                        "/observer.js": ("observer.js", "text/javascript"),
                    }[path]
                    self.send_content((ASSETS / name).read_bytes(), kind + "; charset=utf-8")
                elif path == "/state":
                    state = (run / "observer.json").resolve()
                    events = json.loads(state.read_text(encoding="utf-8")) if state.is_relative_to(run) and state.is_file() else []
                    reports = [name for name in REPORTS if self.report(name)]
                    self.send_content(json.dumps({"archive": saved, "events": events, "reports": reports}).encode(),
                                      "application/json")
                elif path.startswith("/reports/") and path[9:] in REPORTS and (report := self.report(path[9:])):
                    self.send_content(report.read_bytes(),
                                      "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
                elif path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                else:
                    self.send_error(404)
            except (OSError, ValueError):
                self.send_error(503, "Observer evidence temporarily unavailable")

        def report(self, name):
            for folder in ("report/reports", "reports"):
                path = (run / folder / name).resolve()
                if path.is_relative_to(run) and path.is_file():
                    return path
            return None

        def send_content(self, content, kind):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *_):
            pass  # Browser polling does not need terminal output.

    return ObserverHandler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="the demo output directory, which may not exist yet")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535 or (hasattr(os, "geteuid") and os.geteuid() == 0):
        parser.error("Run the observer as a regular user on a port from 1024 to 65535.")
    try:
        with ThreadingHTTPServer(("127.0.0.1", args.port), handler_for(args.run.resolve(), archived())) as server:
            print(f"Observer ready at http://127.0.0.1:{args.port}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Observer could not start: {exc}\n")


if __name__ == "__main__":
    main()
