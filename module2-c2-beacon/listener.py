#!/usr/bin/env python3
"""Record loopback HTTP check-ins in a fresh CSV."""

import argparse
import csv
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log_path", type=Path, help="new CSV path for this run")
    args = parser.parse_args()

    class CheckInHandler(BaseHTTPRequestHandler):
        timeout = 5

        def do_POST(self) -> None:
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
        with HTTPServer(("127.0.0.1", 8765), CheckInHandler) as server:
            with args.log_path.open("x", newline="", encoding="utf-8") as log_file:
                writer = csv.writer(log_file, lineterminator="\n")
                writer.writerow(("timestamp", "source"))
                log_file.flush()
                print(f"Listening on 127.0.0.1:8765. Writing {args.log_path}", flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        parser.exit(1, f"Listener failed: {exc}\n")


if __name__ == "__main__":
    main()
