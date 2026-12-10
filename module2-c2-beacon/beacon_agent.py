#!/usr/bin/env python3
"""Send fixed HTTP check-ins to the loopback test listener."""

import argparse
import random
import time
from contextlib import closing
from http.client import HTTPConnection, HTTPException

PAYLOAD = b'{"event":"check-in"}'


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=int, default=900, help="run time in seconds (default: 900)")
    args = parser.parse_args()
    if args.duration <= 0:
        parser.error("--duration must be positive")

    deadline = time.monotonic() + args.duration
    sent = 0
    try:
        while time.monotonic() < deadline:
            with closing(HTTPConnection("127.0.0.1", 8765, timeout=5)) as connection:
                connection.request("POST", "/check-in", PAYLOAD, {"Content-Type": "application/json"})
                with connection.getresponse() as response:
                    if response.status != 204:
                        raise HTTPException(f"listener returned HTTP {response.status}")
            sent += 1
            time.sleep(max(0, min(random.uniform(5, 15), deadline - time.monotonic())))
    except (OSError, HTTPException) as exc:
        parser.exit(1, f"Check-in failed after {sent} acknowledgements: {exc}\n")
    print(f"Acknowledged check-ins: {sent}")


if __name__ == "__main__":
    main()
