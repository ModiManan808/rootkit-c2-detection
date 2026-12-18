"""Scope the distributed HTTP workload to the isolated teaching network."""

from ipaddress import IPv4Address, IPv4Network
import re

LOOPBACK = "127.0.0.1"
PORT = 8765
HOST_ONLY = IPv4Network("192.168.206.0/24")


def lab_host(value, network=HOST_ONLY):
    network = IPv4Network(network)
    if not any(network.subnet_of(IPv4Network(block)) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("Select a private host-only IPv4 subnet.")
    if not isinstance(value, str):
        raise ValueError(f"Expected a host address on {HOST_ONLY}.")
    address = IPv4Address(value)
    if address not in network or address in (network.network_address, network.broadcast_address):
        raise ValueError(f"Expected a host address on {network}.")
    return str(address)


def lab_pair(source, target, network=HOST_ONLY):
    source, target = lab_host(source, network), lab_host(target, network)
    if source == target:
        raise ValueError("Choose distinct Ubuntu and Kali addresses.")
    return source, target


def evidence_key(run, sample):
    if (not isinstance(run, str) or not re.fullmatch(r"[0-9a-f]{32}", run)
            or sample not in ("health-checks", "irregular-http")):
        raise ValueError("Invalid benign experiment or workload.")
    return f"{run}-{sample}.csv"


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
