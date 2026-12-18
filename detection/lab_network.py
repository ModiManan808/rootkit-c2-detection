"""Scope the distributed HTTP workload to the isolated teaching network."""

from ipaddress import IPv4Address, IPv4Network

LOOPBACK = "127.0.0.1"
PORT = 8765
HOST_ONLY = IPv4Network("192.168.206.0/24")


def lab_host(value):
    if not isinstance(value, str):
        raise ValueError(f"Expected a host address on {HOST_ONLY}.")
    address = IPv4Address(value)
    if address not in HOST_ONLY or address in (HOST_ONLY.network_address, HOST_ONLY.broadcast_address):
        raise ValueError(f"Expected a host address on {HOST_ONLY}.")
    return str(address)


def lab_pair(source, target):
    source, target = lab_host(source), lab_host(target)
    if source == target:
        raise ValueError("Choose distinct Ubuntu and Kali addresses.")
    return source, target


def reconcile_remote(requests, listener, source):
    """Match each transferred Kali record to its Ubuntu PCAP observation."""
    from detection.beacon_detector import read_csv

    arrivals = read_csv(listener)
    captured = sorted(requests)
    logged = sorted(stamp.timestamp() for stamp in arrivals.get(source, []))
    if set(arrivals) != {source} or not captured or len(logged) != len(captured):
        raise ValueError("Kali listener and Ubuntu PCAP counts differ by source.")
    if any(abs(a - b) > 5 for a, b in zip(captured, logged, strict=True)):
        raise ValueError("Kali listener timestamps differ from Ubuntu PCAP by more than five seconds.")
