"""Check that a benign loopback replay copy changes only IPv4/TCP checksums."""

import json
from itertools import zip_longest

from detection.run_manifest import fingerprint

CHECKSUM_OPERATION = "tcprewrite --fixcsum"


def verify_checksum_copy(raw, derived):
    from scapy.all import IP, TCP, PcapReader, Scapy_Exception, checksum
    from scapy.layers.inet import in4_chksum

    def without_checksums(packet, validate):
        frame = bytearray(packet.original)
        if IP in packet and TCP in packet:
            ip = packet[IP]
            start = len(frame) - len(ip.original)
            tcp = start + ip.ihl * 4
            if validate and (checksum(bytes(frame[start:tcp]))
                             or in4_chksum(6, ip, bytes(frame[tcp:start + ip.len]))):
                raise ValueError("Replay copy contains an invalid IPv4 or TCP checksum.")
            frame[start + 10:start + 12] = b"\x00\x00"
            frame[tcp + 16:tcp + 18] = b"\x00\x00"
        return frame

    try:
        with PcapReader(str(raw)) as original, PcapReader(str(derived)) as replay:
            if original.linktype != replay.linktype:
                raise ValueError("Checksum copy changed the PCAP link type.")
            count = 0
            for count, (before, after) in enumerate(zip_longest(original, replay), 1):
                if (before is None or after is None or before.time != after.time
                        or before.wirelen != after.wirelen
                        or without_checksums(before, False) != without_checksums(after, True)):
                    raise ValueError(f"Checksum copy changed packet order, timestamps or non-checksum bytes at packet {count}.")
            if not count:
                raise ValueError("Checksum copy contains no packets.")
    except (Scapy_Exception, TypeError, IndexError, AttributeError) as exc:
        raise ValueError(f"Cannot verify checksum-only replay copy: {exc}") from exc


def read_checksum_provenance(raw, derived, record):
    provenance = json.loads(record.read_text(encoding="utf-8"))
    if (not isinstance(provenance, dict) or provenance.get("operation") != CHECKSUM_OPERATION
            or not isinstance(provenance.get("version"), str) or not provenance["version"].strip()
            or provenance.get("raw_sha256") != fingerprint(raw)
            or provenance.get("derived_sha256") != fingerprint(derived)):
        raise ValueError("Checksum replay provenance or hashes do not match the retained captures.")
    verify_checksum_copy(raw, derived)
    return provenance
