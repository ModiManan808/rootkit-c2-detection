"""Read Zeek JSON conn, HTTP and notice logs without invoking Zeek."""

from detection.adapters.network_logs import Record, endpoint, json_lines, timestamp

PORTS = ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")


def read(files):
    for kind, role in (("flow", "conn"), ("http", "http"), ("alert", "notice")):
        for line, row in json_lines(files[role]):
            uid = row.get("uid")
            uid = uid if isinstance(uid, str) and uid else None
            if kind == "flow" and row.get("proto") != "tcp":
                continue
            if kind == "http" and (row.get("method"), row.get("uri")) != ("POST", "/check-in"):
                continue
            signal = row.get("note") if kind == "alert" else None
            if kind == "alert" and (not isinstance(signal, str) or not signal):
                raise ValueError(f"{line}: missing notice type")
            yield Record(kind, uid, endpoint(row, PORTS), timestamp(row.get("ts")), line, signal=signal)
