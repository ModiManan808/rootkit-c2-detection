#!/usr/bin/env python3
"""Record benign HTTP check-ins in a fresh CSV."""

import argparse
import csv
import json
from hashlib import sha256
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detection.lab_network import HOST_ONLY, LOOPBACK, PORT, evidence_key, lab_pair


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log_path", type=Path, help="new CSV path for this run")
    parser.add_argument("--bind", default=LOOPBACK, help="Kali host-only IP for the distributed lab")
    parser.add_argument("--allow-source", help="Ubuntu host-only IP for the distributed lab")
    parser.add_argument("--subnet", default=str(HOST_ONLY))
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--persistent", action="store_true", help="store one CSV per run and workload under log_path")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Use an unprivileged port from 1024 to 65535.")
    if args.bind != LOOPBACK or args.allow_source or args.persistent:
        try:
            args.allow_source, args.bind = lab_pair(args.allow_source, args.bind, args.subnet)
        except ValueError as exc:
            parser.error(str(exc))

    class CheckInHandler(BaseHTTPRequestHandler):
        timeout = 5

        def do_GET(self):
            if not args.persistent or self.client_address[0] != args.allow_source:
                self.send_error(404)
                return
            if self.path == "/ready":
                self.send_response(204)
                self.end_headers()
                return
            try:
                empty, route, run, sample = self.path.split("/")
                if empty or route != "evidence":
                    raise ValueError
                path = args.log_path / evidence_key(run, sample)
                if path.is_symlink():
                    raise ValueError
                content = path.read_bytes()
            except (ValueError, FileNotFoundError):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Evidence-SHA256", sha256(content).hexdigest())
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self) -> None:
            if args.allow_source and self.client_address[0] != args.allow_source:
                self.send_error(403)
                return
            if self.path != "/check-in":
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 256 or self.headers.get_content_type() != "application/json":
                    raise ValueError
                body = self.rfile.read(length)
                if len(body) != length or json.loads(body) != {"event": "check-in"}:
                    raise ValueError
            except ValueError:
                self.send_error(400, "Expected a JSON check-in")
                return

            record = datetime.now(timezone.utc).isoformat(), self.client_address[0]
            if args.persistent:
                try:
                    path = args.log_path / evidence_key(self.headers.get("X-Lab-Run"), self.headers.get("X-Lab-Workload"))
                    if path.is_symlink():
                        raise ValueError
                except ValueError:
                    self.send_error(400, "Expected a valid experiment and workload")
                    return
                if path.exists() and len(path.read_bytes().splitlines()) >= 14:
                    self.send_error(409, "Workload evidence is closed")
                    return
                with path.open("a", newline="", encoding="utf-8") as evidence:
                    rows = csv.writer(evidence, lineterminator="\n")
                    if not evidence.tell():
                        rows.writerow(("timestamp", "source"))
                    rows.writerow(record)
            else:
                writer.writerow(record)
                log_file.flush()
            self.send_response(204)
            self.end_headers()

    try:
        with HTTPServer((args.bind, args.port), CheckInHandler) as server:
            if args.persistent:
                args.log_path.mkdir(mode=0o700, parents=True, exist_ok=True)
                print(f"Listening on {args.bind}:{args.port}. Evidence directory {args.log_path}", flush=True)
                server.serve_forever()
                return
            with args.log_path.open("x", newline="", encoding="utf-8") as log_file:
                writer = csv.writer(log_file, lineterminator="\n")
                writer.writerow(("timestamp", "source"))
                log_file.flush()
                print(f"Listening on {args.bind}:{args.port}. Writing {args.log_path}", flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        parser.exit(1, f"Listener failed: {exc}\n")


if __name__ == "__main__":
    main()
