#!/usr/bin/env python3
"""Record benign HTTP check-ins in a fresh CSV."""

import argparse
import csv
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detection.lab_network import LOOPBACK, PORT, lab_pair


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log_path", type=Path, help="new CSV path for this run")
    parser.add_argument("--bind", default=LOOPBACK, help="Kali host-only IP for the distributed lab")
    parser.add_argument("--allow-source", help="Ubuntu host-only IP for the distributed lab")
    args = parser.parse_args()
    if args.bind != LOOPBACK or args.allow_source:
        try:
            args.allow_source, args.bind = lab_pair(args.allow_source, args.bind)
        except ValueError as exc:
            parser.error(str(exc))

    class CheckInHandler(BaseHTTPRequestHandler):
        timeout = 5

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

            writer.writerow((datetime.now(timezone.utc).isoformat(), self.client_address[0]))
            log_file.flush()
            self.send_response(204)
            self.end_headers()

    try:
        with HTTPServer((args.bind, PORT), CheckInHandler) as server:
            with args.log_path.open("x", newline="", encoding="utf-8") as log_file:
                writer = csv.writer(log_file, lineterminator="\n")
                writer.writerow(("timestamp", "source"))
                log_file.flush()
                print(f"Listening on {args.bind}:{PORT}. Writing {args.log_path}", flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        parser.exit(1, f"Listener failed: {exc}\n")


if __name__ == "__main__":
    main()
