"""Serve the research observer and optional experiment manager on IPv4 localhost."""

import argparse
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detection.correlation.saved_evidence import beacon_finding, kernel_walkthrough, rootkit_findings
from detection.correlation.lifecycle_evidence import import_journal
from detection.beacon_detector import read_csv
from detection.detection_result import EvidenceOrigin
from detection.run_manifest import verified_run
from demo.experiment_manager import Experiments

ARCHIVE = ROOT / "docs/evidence"
ASSETS = Path(__file__).with_name("dashboard")
REPORTS = ("summary.docx", "rootkit_process_hiding.docx", "rootkit_module_hiding.docx", "http_beaconing.docx")


def archived():
    transcript = ARCHIVE / "full_demo_transcript.log"
    ebpf = ROOT / "ebpf/ground_truth_logs/ground_truth_run.log"
    findings = [row.to_dict() for row in rootkit_findings(transcript, ebpf)]
    stages, walkthroughs = kernel_walkthrough(transcript, findings)
    scan_checkpoint = None
    with transcript.open(encoding="utf-8") as stream:
        for line in stream:
            if "DETECTION VERIFICATION (per-event" in line:
                break
            if match := re.search(r"still running \((\d+m \d+s) elapsed\)", line):
                scan_checkpoint = match[1]
    first_beacon = min(stamp for stamps in read_csv(ARCHIVE / "beacon_pcap_checkins.csv").values() for stamp in stamps)
    return {
        "rootkit": findings,
        "walkthroughs": walkthroughs,
        "stages": stages,
        "rkhunter_checkpoint": scan_checkpoint,
        "beacon_started_at": first_beacon.isoformat(),
        "logs": {name: (ARCHIVE / name).read_text(encoding="utf-8", errors="replace")[:2500]
                 for name in ("auditd_module_load.log", "rkhunter_full_scan.log")},
        "beacon": beacon_finding(ARCHIVE / "beacon_pcap_checkins.csv", ARCHIVE / "beacon_pcap_run.pcap").to_dict(),
    }


def imported_kernel(path):
    run, inputs, digest = verified_run(path)
    if run["mode"] != "analyze" or "lifecycle" not in inputs:
        raise ValueError("Select a finalized analyze run with an imported lifecycle journal.")
    origin = EvidenceOrigin(run["configuration"].get("lifecycle_origin", "external"))
    trial = import_journal(inputs["lifecycle"], origin, inputs.get("corroboration"))
    findings = {}
    for kind in ("process", "module"):
        findings[kind] = []
        for result in trial.for_kind(kind)[:30]:
            row = result.to_dict()
            row["raw_output"] = {key: str(value) if key.endswith("_ns") else value
                                 for key, value in result.raw_output.items()}
            findings[kind].append(row)
    return {"id": run["id"], "origin": origin.value, "manifest_sha256": digest,
            "journal_sha256": trial.journal_sha256, "journal": trial.path.as_posix(),
            "corroboration": trial.independent_path.as_posix() if trial.independent_path else None,
            "telemetry_issue": trial.telemetry_issue, "corroboration_issue": trial.corroboration_issue,
            "findings": findings}


def handler_for(run, saved, manager=None):
    class ObserverHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            port = self.server.server_port
            if self.headers.get("Host") not in {f"127.0.0.1:{port}", f"localhost:{port}"}:
                self.send_error(403)
                return
            request = urlsplit(self.path)
            path = request.path
            params = parse_qs(request.query)
            try:
                if path in ("/", "/observer.css", "/observer.js"):
                    name, kind = {
                        "/": ("index.html", "text/html"),
                        "/observer.css": ("observer.css", "text/css"),
                        "/observer.js": ("observer.js", "text/javascript"),
                    }[path]
                    self.send_content((ASSETS / name).read_bytes(), kind + "; charset=utf-8")
                elif path == "/state":
                    if manager:
                        selected = params.get("id", [None])[0]
                        self.send_content(json.dumps({"archive": saved, **manager.state(selected)}).encode(),
                                          "application/json")
                        return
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
                elif path == "/evidence" and manager:
                    artifact = manager.artifact(params.get("id", [None])[0], params.get("name", [None])[0])
                    if artifact.suffix in {".docx", ".pcap"}:
                        self.send_content(artifact.read_bytes(), "application/octet-stream", artifact.name)
                    else:
                        with artifact.open("rb") as evidence:
                            raw = evidence.read(64_001)
                        if len(raw) > 64_000:
                            raw = raw[:64_000] + b"\n[Preview truncated at 64 KB]\n"
                        self.send_content(raw.decode("utf-8", errors="replace").encode(), "text/plain; charset=utf-8")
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

        def do_POST(self):
            if not manager:
                self.send_error(501)
                return
            port = self.server.server_port
            host = self.headers.get("Host")
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 8192:
                    raise ValueError
                self.connection.settimeout(5)
                raw = self.rfile.read(size)
                if len(raw) != size:
                    raise ValueError
            except (OSError, ValueError):
                self.send_error(400, "Invalid action body")
                return
            if (self.path != "/action" or host not in {f"127.0.0.1:{port}", f"localhost:{port}"}
                    or self.headers.get("Origin") != f"http://{host}" or self.headers.get("X-Lab-Token") != manager.token
                    or self.headers.get("Content-Type") != "application/json"):
                self.send_error(403)
                return
            try:
                body = json.loads(raw)
                result = manager.action(body)
            except (OSError, ValueError) as exc:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(exc)}).encode())
            else:
                self.send_content(json.dumps(result).encode(), "application/json")

        def send_content(self, content, kind, filename=None):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            if filename and re.fullmatch(r"[a-zA-Z0-9_.-]+", filename):
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            try:
                self.end_headers()
                self.wfile.write(content)
            except ConnectionError:
                pass  # A local browser may close a polling request during navigation.

        def log_message(self, *_):
            pass  # Browser polling does not need terminal output.

    return ObserverHandler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="the demo output directory, which may not exist yet")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--manage", action="store_true", help="use the directory as the experiment workspace")
    parser.add_argument("--kernel-helper", type=Path, help="optional administrator-installed benign kernel collector")
    parser.add_argument("--kernel-evidence", type=Path, help="optional finalized lifecycle analyze run to display")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535 or (hasattr(os, "geteuid") and os.geteuid() == 0):
        parser.error("Run the observer as a regular user on a port from 1024 to 65535.")
    manager = None
    try:
        run = args.run.resolve()
        if any(run.is_relative_to(path) for path in (ARCHIVE, ROOT / "docs/reports", ROOT / "ebpf/ground_truth_logs")):
            raise ValueError("Use a workspace outside the archived evidence.")
        saved = archived()
        if args.kernel_evidence:
            saved["imported_kernel"] = imported_kernel(args.kernel_evidence)
        helper = None
        if args.kernel_helper:
            from demo.kernel_bridge import installed_helper

            if sys.platform != "linux" or not args.manage:
                raise ValueError("The kernel helper requires Ubuntu management mode.")
            helper = installed_helper(args.kernel_helper)
        manager = Experiments(run, ROOT, helper) if args.manage else None
        with ThreadingHTTPServer(("127.0.0.1", args.port), handler_for(run, saved, manager)) as server:
            print(f"Observer ready at http://127.0.0.1:{args.port}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Observer could not start: {exc}\n")
    finally:
        if manager:
            manager.close()


if __name__ == "__main__":
    main()
