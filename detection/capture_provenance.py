"""Check that a benign HTTP replay copy changes only IPv4/TCP checksums."""

import json
import os
import struct
from itertools import zip_longest

from detection.run_manifest import fingerprint

CHECKSUM_OPERATION = "tcprewrite --fixcsum"
PCAP_ENVELOPE = "original-classic-pcap-headers"
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
         b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}


def pcap_header(stream):
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in MAGIC:
        raise ValueError("Expected a complete classic PCAP header.")
    endian, units = MAGIC[header[:4]]
    snaplen, linktype = struct.unpack(endian + "II", header[16:])
    return header, endian, units, snaplen, linktype


def pcap_records(stream, envelope):
    _, endian, units, snaplen, _ = envelope
    file_size = os.fstat(stream.fileno()).st_size
    while header := stream.read(16):
        if len(header) != 16:
            raise ValueError("Incomplete PCAP record header.")
        seconds, fraction, captured, wire = struct.unpack(endian + "IIII", header)
        if fraction >= units or captured > min(snaplen, wire, file_size - stream.tell()):
            raise ValueError("Invalid PCAP timestamp or capture length.")
        frame = stream.read(captured)
        if len(frame) != captured:
            raise ValueError("Incomplete PCAP packet.")
        yield header, seconds, fraction, captured, wire, frame


def preserve_pcap_envelope(raw, rewritten, corrected):
    """Use the original PCAP metadata with independently checked corrected frames."""
    with raw.open("rb") as original, rewritten.open("rb") as replay, corrected.open("xb") as output:
        before, after = pcap_header(original), pcap_header(replay)
        if before[4] != after[4]:
            raise ValueError("Checksum tool changed the PCAP link type.")
        output.write(before[0])
        for index, (left, right) in enumerate(zip_longest(pcap_records(original, before),
                                                           pcap_records(replay, after)), 1):
            if (left is None or right is None or left[1] != right[1] or left[3:5] != right[3:5]
                    or left[2] * after[2] // before[2] != right[2]):
                raise ValueError(f"Checksum tool changed packet count, order, timestamps or lengths at packet {index}.")
            output.write(left[0])
            output.write(right[5])


def verify_pcap_envelope(raw, derived):
    with raw.open("rb") as original, derived.open("rb") as replay:
        before, after = pcap_header(original), pcap_header(replay)
        if before[0] != after[0]:
            raise ValueError("Checksum copy changed the classic PCAP header.")
        for left, right in zip_longest(pcap_records(original, before), pcap_records(replay, after)):
            if left is None or right is None or left[0] != right[0]:
                raise ValueError("Checksum copy changed the original PCAP record headers.")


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
    if "envelope" in provenance:
        if provenance["envelope"] != PCAP_ENVELOPE:
            raise ValueError("Unknown checksum replay PCAP envelope method.")
        verify_pcap_envelope(raw, derived)
    return provenance
