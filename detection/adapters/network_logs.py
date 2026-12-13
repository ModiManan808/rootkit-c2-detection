"""Fields shared by the file-only network security adapters."""

import json
import math
from datetime import datetime
from typing import NamedTuple

Endpoint = tuple[str, int, str, int]


class Record(NamedTuple):
    kind: str
    flow: str | None
    endpoint: Endpoint | None
    timestamp: float
    line: str
    transaction: int | None = None
    signal: str | None = None


def json_lines(path):
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path.name}:{number}: expected a JSON object")
            yield f"{path.name}:{number}", row


def endpoint(row, keys):
    src, sport, dst, dport = (row.get(key) for key in keys)
    if isinstance(src, str) and isinstance(dst, str) and all(
        type(port) is int and 0 < port <= 65535 for port in (sport, dport)
    ):
        return src, sport, dst, dport
    return None


def timestamp(value):
    if isinstance(value, str):
        value = value.replace("Z", "+00:00")
        if len(value) >= 24 and value[-5] in "+-" and value[-4:].isdigit():
            value = f"{value[:-2]}:{value[-2:]}"
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None:
            return stamp.timestamp()
    if type(value) in (int, float) and math.isfinite(value):
        return float(value)
    raise ValueError("Missing or invalid packet timestamp")
