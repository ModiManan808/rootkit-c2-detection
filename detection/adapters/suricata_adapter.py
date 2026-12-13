"""Read Suricata EVE JSON without invoking Suricata."""

from detection.adapters.network_logs import Record, endpoint, json_lines, timestamp

PORTS = ("src_ip", "src_port", "dest_ip", "dest_port")


def read(files):
    for line, row in json_lines(files["eve"]):
        kind = row.get("event_type")
        if not isinstance(kind, str):
            raise ValueError(f"{line}: missing event_type")
        if kind not in ("http", "flow", "alert"):
            continue
        protocol = row.get("proto")
        if protocol is not None and protocol != "TCP":
            continue
        flow = row.get("flow_id")
        flow = str(flow) if type(flow) is int else None
        tx = row.get("tx_id")
        tx = tx if type(tx) is int and tx >= 0 else None
        if kind == "http":
            http = row.get("http")
            if not isinstance(http, dict):
                raise ValueError(f"{line}: missing HTTP record")
            if (http.get("http_method"), http.get("url")) != ("POST", "/check-in"):
                continue
        signal = None
        if kind == "alert":
            alert = row.get("alert")
            if not isinstance(alert, dict) or type(alert.get("signature_id")) is not int:
                raise ValueError(f"{line}: missing alert signature_id")
            signal = str(alert["signature_id"])
        details = row.get("flow")
        stamp = details.get("start", row.get("timestamp")) if kind == "flow" and isinstance(details, dict) else row.get("timestamp")
        yield Record(kind, flow, endpoint(row, PORTS), timestamp(stamp), line, tx, signal)
